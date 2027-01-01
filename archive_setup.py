"""Запуск ZIP, передача проверенного комплекта мастеру и возвращение к исходному пользователю."""
import base64
import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import appinfo
from archive_windows import rename_folder
import deployment
import privatefiles
import programfiles


def _closed_dir(path: Path) -> None:
    if path.exists():
        privatefiles._check_path(path)
        import winacl
        if winacl._problem(path, winacl.FOLDER_MASK, "служебной папки"):
            raise PermissionError("Существующая служебная папка не защищена")
    else:
        _closed_dir(path.parent)
        programfiles.mkdir(path)


def provision(source: Path) -> Path:
    """Только от повышенного helper; чужую установленную копию/неизвестные файлы не заменять."""
    import archive_runtime
    import winacl
    data = deployment.read_manifest(source)
    if deployment.installed_with_service(source):
        raise ValueError("Установленная через Installer копия не переносится как архив")
    if archive_runtime.conflicting_service():
        raise RuntimeError("Уже работает служба установленной копии. Нельзя включать две защиты параллельно")
    target = deployment.archive_target(data, source)
    if target.exists():
        privatefiles._check_path(target)
        if not winacl.admin_only(target / "StretchBIT.exe")[0] or deployment.installed_with_service(target) or \
                deployment.manifest_id(deployment.read_manifest(target)) != deployment.manifest_id(data):
            raise FileExistsError("В целевой папке уже есть другая копия. Её файлы не перезаписаны")
    else:
        copy_package(source, target, data)
    return finalize(target)


def _can_transfer(source, target):
    # Перенос допустим только из одноразовой защищённой копии работающего мастера.
    # Распакованный ZIP, действующая установка и каталог отката остаются на месте.
    if not (sys.platform == "win32" and getattr(sys, "frozen", False)
            and source == Path(sys.executable).parent
            and source.parent == target.parent == deployment.program_files()
            and re.fullmatch(r"StretchBIT-maint-[0-9a-f]{32}", source.name)):
        return False
    import winacl
    privatefiles._check_path(source)
    return not winacl._problem(source, winacl.FOLDER_MASK, "мастера")


def _transfer_file(source, relative, dest, digest, transfer):
    path = source / relative
    if transfer and relative.parts[:2] in (("app", "tools"), ("app", "vpn")):
        # Вспомогательные пакеты не нужны запущенному мастеру. Проверяем файл до
        # переноса и повторно в finalize перед созданием задания. Hardlink запрещён.
        with programfiles.locked_input(path, source) as (stream, _):
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Файл архива изменён: {relative.name}")
        privatefiles._check_path(dest)
        try:
            path.rename(dest)  # в Windows без замены, в пределах Program Files
            return
        except OSError as error:
            if getattr(error, "winerror", None) not in (5, 17, 32, 33) or dest.exists():
                raise
            # При блокировке переименования остаётся обычное проверенное копирование.
    programfiles.copy_verified(path, dest, source, digest)


def _clean_partial(files, folders):
    # Повторяем только занятые файлы одним пакетом, с общим лимитом ожидания.
    remaining = list(reversed(files))
    failed = None
    for delay in (0, 0.1, 0.2, 0.4, 0.8):
        if not remaining:
            break
        if delay:
            time.sleep(delay)
        pending = []
        for path in remaining:
            try:
                privatefiles._check_path(path)
                path.unlink(missing_ok=True)
            except OSError as error:
                if getattr(error, "winerror", None) in (32, 33) and delay < 0.8:
                    pending.append(path)
                elif failed is None:
                    failed = error
        remaining = pending
    for directory in reversed(folders):
        try:
            privatefiles._check_path(directory)
            directory.rmdir()
        except FileNotFoundError:
            pass
        except OSError as error:
            failed = failed or error
    return failed


def copy_package(source, target, data, progress=lambda *_: None):
    privatefiles._check_path(target.parent)
    transfer = _can_transfer(source, target)
    stage = target.with_name(target.name + ".setup-" + uuid.uuid4().hex)
    programfiles.mkdir(stage)
    files, folders = [], [stage]
    try:
        for i, (name, digest) in enumerate(data["files"].items()):
            if i % 16 == 0:
                progress(8 + i * 40 // len(data["files"]), "Копирование компонентов")
            relative = deployment.relative_file(name)
            path = stage / relative
            missing = []
            parent = path.parent
            while parent != stage and not parent.exists():
                missing.append(parent)
                parent = parent.parent
            for directory in reversed(missing):
                programfiles.mkdir(directory)
                folders.append(directory)
            files.append(path)
            programfiles.retry_busy(_transfer_file, source, relative, path, digest, transfer)
        manifest = stage / deployment.MANIFEST
        files.append(manifest)
        programfiles.write_new(manifest, json.dumps(
            data, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        progress(48, "Проверка прав доступа")
        programfiles.publish_acl(stage)
        rename_folder(stage, target)  # без замены существующей папки
    except BaseException as original:
        # Ошибка уборки не должна подменять первоначальную причину остановки.
        cleanup_error = _clean_partial(files, folders)
        if cleanup_error:
            original.cleanup_error = cleanup_error
            original.add_note(f"Не удалось полностью очистить {stage}. {cleanup_error}")
        raise


def _verify_file(target, name, expected):
    import winacl
    path = target / deployment.relative_file(name)
    if not winacl.admin_only(path)[0]:
        raise PermissionError("Файлы архивной копии не защищены")
    with programfiles.locked_input(path, target) as (stream, _):
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"Файлы архивной копии изменены: {path.name}")


def finalize(target: Path, confirm=None, progress=lambda *_: None) -> Path:
    """Настройка только уже защищённой копии, без повторного переноса."""
    import archive_runtime
    import trustseal
    import winacl
    privatefiles._check_path(target)
    if not target.is_relative_to(deployment.program_files()) or \
            not winacl.admin_only(target / "StretchBIT.exe")[0] or \
            deployment.installed_with_service(target):
        raise PermissionError("Завершать настройку можно только из защищённой архивной копии")
    if archive_runtime.conflicting_service():
        raise RuntimeError("Уже работает служба установленной копии. Нельзя включать две защиты параллельно")
    if not winacl.admin_only(target / deployment.MANIFEST)[0]:
        raise PermissionError("Список файлов архивной копии не защищён")
    data = deployment.read_manifest(target)
    for index, (name, expected) in enumerate(data["files"].items()):
        if index % 16 == 0:
            progress(66 + index * 12 // len(data["files"]), "Проверка установленной копии")
        programfiles.retry_busy(_verify_file, target, name, expected)
    for name in ("cache", "logs", "reports", "quarantine_data"):
        directory = target / "app" / name
        if not directory.exists():
            programfiles.mkdir(directory)
        privatefiles.protect_directory(directory, recursive=True, system_only=True)
    trustseal.ensure_root()
    state = archive_runtime.data_dir(target)
    _closed_dir(state)
    owner_file = state / "archive-owner.json"
    expected_owner = {"root": str(target), "manifest": deployment.manifest_id(data)}
    if data.get("setup"):
        expected_owner["issuer"] = appinfo.REPORTS_PUBLIC_KEY
    if owner_file.exists():
        if json.loads(owner_file.read_text(encoding="utf-8")) != expected_owner:
            raise ValueError("Служебная папка относится к другой архивной копии")
    else:
        programfiles.write_new(owner_file, json.dumps(expected_owner).encode("utf-8"))
    config = state / "config.json"
    if not config.exists():
        programfiles.write_new(config, b'{"launcher_allowed": true, "enabled": false}')
    ready = target / (deployment.PENDING_FILE if data.get("setup") else deployment.READY_FILE)
    created_ready = not ready.exists()
    if created_ready:
        programfiles.write_new(ready, json.dumps(
            {"format": 1, "manifest": deployment.manifest_id(data),
             "task": deployment.task_name(target)}).encode("utf-8"))
        programfiles.publish_acl(ready)
        # Ready не даёт прав; пользователь может прочитать адрес своей настроенной копии.
        # Сам код и запись по-прежнему принадлежат BA, не текущему user.
    try:
        progress(79, "Регистрация задачи защиты")
        archive_runtime.register_task(target, state)
        if data.get("setup"):
            from archive_windows import probe
            progress(82, "Проверка подключения ядра")
            probe(target)
            if confirm:
                confirm()
            ready.rename(target / deployment.READY_FILE)
    except (OSError, subprocess.SubprocessError):
        if created_ready:
            ready.unlink(missing_ok=True)
        raise
    return target


def _message(text: str, flags: int = 0x30) -> int:
    return ctypes.windll.user32.MessageBoxW(None, text, "StretchBIT: архивная копия", flags)


def _preparation_clock():
    # Только ограниченные числа для замеров. Текст из среды не попадает в PowerShell.
    now = time.perf_counter_ns() // 1_000_000

    def number(key):
        value = os.environ.get(key, "")
        return int(value) if 0 < len(value) <= 15 and value.isascii() and value.isdecimal() else 0

    elapsed = number("STRETCHBIT_ZIP_CHECK_MS")
    launch = number("STRETCHBIT_ZIP_LAUNCH_MS")
    return f"{min(elapsed, 3600000)},{now - launch if 0 < launch <= now <= launch + 3600000 else 0},{now}"


def _start_provisioner(source: Path, data: dict, nonce=None, mode="install", options=6):
    """В UAC передаётся проверенный текст, не EXE/DLL или PS1 из исходной папки."""
    from service import elevate
    with programfiles.locked_input(source / deployment.MANIFEST, source) as (stream, _):
        raw = stream.read(deployment.MAX_MANIFEST + 1)
    try:
        verified = deployment.parse_manifest(raw, appinfo.ARCHIVE_PUBLIC_KEY)
    except ValueError as exc:
        raise ValueError("Список файлов архива изменён или его подпись недействительна") from exc
    if verified != data:
        raise ValueError("Список файлов архива изменён")
    # Проверяем маленькие файлы до UAC. Остальное сверяется при копировании
    # и ещё раз в защищённой папке перед регистрацией задачи.
    from diag import release
    for name in ("app/edition.txt", "app/install-mode.json", release.FILE):
        if name == release.FILE and not appinfo.REPORTS_URL and name not in verified["files"]:
            continue
        with programfiles.locked_input(source / name, source) as (stream, _):
            content = stream.read(deployment.MAX_MANIFEST + 1)
        if len(content) > deployment.MAX_MANIFEST or hashlib.sha256(content).hexdigest() != verified["files"].get(name):
            raise ValueError(f"Файл архива изменён: {name}")
    with programfiles.locked_input(source / "app" / "archive_stage.ps1", source) as (stream, _):
        script = stream.read(256 * 1024)
    if hashlib.sha256(script).hexdigest() != verified["files"].get("app/archive_stage.ps1"):
        raise ValueError("Сценарий настройки архива изменён")
    nonce = uuid.UUID(hex=nonce).hex if nonce else uuid.uuid4().hex
    if mode not in ("install", "remove") or options not in range(8):
        raise ValueError("Неверный режим мастера")
    text = script.decode("utf-8").replace(
        "__SOURCE_BASE64__", base64.b64encode(str(source).encode("utf-8")).decode("ascii")).replace(
        "__MANIFEST_SHA256__", hashlib.sha256(raw).hexdigest()).replace("__NONCE__", nonce).replace(
        "__MODE__", mode).replace("__OPTIONS__", str(int(options))).replace("__PARENT__", str(os.getpid()))
    text = text.replace("__CLOCKS__", _preparation_clock())
    # Передаём тот же проверенный сценарий без пустых строк, отступов и комментариев.
    text = "\n".join(line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    encoded = base64.b64encode(text.encode("utf-16-le")).decode("ascii")
    buffer = ctypes.create_unicode_buffer(32768)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    size = kernel.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    system = Path(buffer.value)
    executable = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    parameters = subprocess.list2cmdline(["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded])
    if len(str(executable)) + len(parameters) + 4 >= 32767:
        raise ValueError("Слишком длинная команда первичной настройки")
    info = elevate.SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = elevate.SEE_MASK_NOCLOSEPROCESS
    from trustseal import is_admin
    info.lpVerb = "open" if mode == "remove" and is_admin() else "runas"
    info.lpFile, info.lpParameters = str(executable), parameters
    info.lpDirectory, info.nShow = str(system), 0
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(elevate.SHELLEXECUTEINFOW)]
    if not shell.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.get_last_error()
        if error == elevate.ERROR_CANCELLED:
            return None
        raise ctypes.WinError(error)
    return info.hProcess


def ensure(argv: list[str]) -> int | None:
    """Исходный пользователь остаётся жив и сам запускает GUI после завершения UAC-helper."""
    if not getattr(sys, "frozen", False) or deployment.installed_with_service():
        return None
    source = deployment.package_root()
    import winacl
    from trustseal import is_admin
    if is_admin():
        _message("Откройте архивную программу обычным запуском, не от имени администратора. "
                 "Она сама запросит UAC только для настройки, сохранив GUI у исходного пользователя.")
        return 1
    if deployment.ready(source) and source.is_relative_to(deployment.program_files()) and \
            winacl.admin_only(sys.executable)[0]:
        return None
    try:
        from archive_user import begin
        return begin(source, deployment.read_manifest(source), argv)
    except (OSError, ValueError, RuntimeError) as error:
        _message(f"Архивная копия не настроена:\n{error}\n\nИсходные файлы сохранены.", 0x10)
        return 1


def cleanup_source(source: Path, target: Path) -> None:
    """Только от user, только совпадающие файлы пакета, после выхода прежнего EXE."""
    from trustseal import is_admin
    if is_admin() or source == target or source.is_relative_to(deployment.program_files()) or \
            source.is_relative_to(target) or target.is_relative_to(source):
        return
    privatefiles._check_path(source)
    original = deployment.read_manifest(source)
    current = deployment.read_manifest(target)
    if deployment.manifest_id(original) != deployment.manifest_id(current):
        raise ValueError("Список исходных файлов изменён; очистка отменена")
    from service import winapi
    for name, expected in original["files"].items():
        path = source / deployment.relative_file(name)
        try:
            with programfiles.locked_input(path, source, deleting=True) as (stream, handle):
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest == expected:
                    if handle is None:
                        path.unlink()
                    else:
                        winapi.delete_by_handle(handle)
        except OSError:
            continue  # занятые/изменённые файлы сохраняются
    if original.get("setup") and source.name == "package":
        launcher = source.parent / "StretchBIT-Setup.exe"
        raw = deployment._manifest_bytes(source)
        if deployment.parse_manifest(raw, appinfo.ARCHIVE_PUBLIC_KEY) != original:
            raise ValueError("Файлы исходной поставки изменились")
        for path, digest in [(launcher, original["setup"]), (source / deployment.MANIFEST,
                              hashlib.sha256(raw).hexdigest())]:
            try:
                with programfiles.locked_input(path, source.parent, deleting=True) as (stream, handle):
                    if hashlib.file_digest(stream, "sha256").hexdigest() == digest:
                        if handle is None:
                            path.unlink()
                        else:
                            winapi.delete_by_handle(handle)
            except OSError:
                continue
    directories = {source / parent for name in original["files"]
                   for parent in deployment.relative_file(name).parents}
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        if directory != source:
            try:
                privatefiles._check_path(directory)
                directory.rmdir()
            except OSError:
                pass
    try:
        source.rmdir()
    except OSError:
        pass


def resume(argv: list[str]) -> int | None:
    from trustseal import is_admin
    if is_admin():
        return 5
    try:
        index = argv.index("--archive-resume")
        source = Path(argv[index + 1]).absolute()
        pid = int(argv[index + 2])
        if argv[index + 3] != "--" or not deployment.ready():
            return 2
        options = int(argv[index + 4])
        if options not in range(8):
            return 2
        from service import winapi, client
        # Ждём старый EXE, но не завершаем ни его, ни какие-либо сторонние процессы.
        if winapi.process_image(pid).casefold() == str(source / "StretchBIT.exe").casefold():
            handle = winapi.k32().OpenProcess(0x100000, False, pid)
            if handle:
                try:
                    winapi.k32().WaitForSingleObject(handle, 15_000)
                finally:
                    winapi.close(handle)
        import time
        deadline = time.monotonic() + 15
        ready = False
        while time.monotonic() < deadline:
            connection = client.connect()
            if connection is not None:
                connection.close()
                ready = True
                break
            time.sleep(0.2)
        if not ready:
            raise OSError("Ядро не отвечает. Запустите мастер восстановления из ZIP.")
        if not deployment.package_root().is_relative_to(deployment.program_files()):
            return 5
        from archive_user import finish_install
        finish_install(deployment.package_root(), options)
        argv[:] = [argv[0]]
        # Удаление выполняется только после открытия главного окна.
        global pending_source
        pending_source = source
        return None
    except (OSError, ValueError, IndexError) as error:
        _message(f"Перенос завершён не полностью: {error}. Исходные файлы сохранены.", 0x10)
        return 1


pending_source = None
