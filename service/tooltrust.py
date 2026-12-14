"""Подтверждение списков доверия: READ-handle исходного GUI, снимок и точечный доступ."""
import ctypes
import hashlib
import json
import os

from service import scopedfs as fs, winapi
from service.toolpermissions import NeedAdmin

OPERATIONS = frozenset({"trust.inspect", "trust.accept"})
REFERENCED = frozenset({"trust.accept"})
FILES = frozenset({"secure_settings.json", "whitelist.json", "exclusions.json", "overrides.json"})
MAX_BYTES = 1024 * 1024


def config_directory(owner):
    """Каталог токена исходного PID, не ENV, профиля администратора UAC или пути GUI."""
    from ctypes import wintypes
    from diag import edition
    from usercontext import ROAMING, known_folder
    import userdata

    process = winapi.k32().OpenProcess(0x1000, False, owner[2])
    if not process:
        raise PermissionError("Исходное окно программы завершилось")
    with fs.owned(process):
        token = wintypes.HANDLE()
        api = winapi.advapi()
        api.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        if not api.OpenProcessToken(process, winapi.TOKEN_QUERY, ctypes.byref(token)):
            raise winapi.os_error()
        with fs.owned(token.value):
            if winapi.token_sid(token.value) != owner[0] or winapi.session_of(owner[2]) != owner[1]:
                raise PermissionError("Учётная запись исходного окна изменилась")
            return known_folder(ROAMING, token.value) / (
                userdata.NAME + ("-test" if edition.is_test() else ""))


def snapshot(job, handle_value):
    """Читать только уже доступный клиенту объект, не переоткрывать его с правами SYSTEM."""
    handle = winapi.take_handle(job.owner[2], handle_value)
    with fs.owned(handle):
        fs.info(handle, directory=False, single=True)
        path = fs.local_path(handle)
        if path.name not in FILES or os.path.normcase(str(path.parent)) != os.path.normcase(
                str(config_directory(job.owner))):
            raise PermissionError("Разрешены только известные файлы конфигурации исходного пользователя")
        if winapi.handle_owner_sid(handle) != job.owner[0]:
            raise PermissionError("Файл конфигурации принадлежит другой учётной записи")
        before = fs.stamp(handle)
        data = fs.read(handle, MAX_BYTES)
        if fs.stamp(handle) != before:
            raise ValueError("Файл конфигурации изменился во время чтения")
    try:
        document = json.loads(data)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("Повреждён JSON файла конфигурации") from error
    if not isinstance(document, dict):
        raise ValueError("Файл конфигурации должен содержать JSON-объект")
    return path, data, before


def run(operations, job):
    import trustseal
    if not trustseal.root_trusted():
        raise PermissionError("Защищённое хранилище не подготовлено; требуется проверенная установка ядра")
    if job.action == "trust.inspect":
        path, data, stamp = snapshot(job, job.request["handle"])
        value = {"path": str(path), "handle": job.request["handle"],
                 "sha256": hashlib.sha256(data).hexdigest(),
                 "mirror": trustseal.mirror_version(path)}
        return {"ref": operations.catalog.issue(job.owner, "trust-file", value, stamp),
                "sha256": value["sha256"], "name": path.name}
    if not job.admin:
        raise NeedAdmin("Принятие изменённой конфигурации требует подтверждения настроек")
    selected = operations.catalog.get(job.owner, "trust-file", job.request["ref"])
    path, data, stamp = snapshot(job, selected.value["handle"])
    digest = hashlib.sha256(data).hexdigest()
    if str(path) != selected.value["path"] or stamp != selected.stamp or digest != selected.value["sha256"]:
        raise ValueError("Файл изменился после выбора; подтвердите новое содержимое заново")
    operations.catalog.get(job.owner, "trust-file", job.request["ref"], consume=True)
    trustseal.store_confirmed(path, data, selected.value["mirror"])
    return {"persisted": True, "sha256": digest}
