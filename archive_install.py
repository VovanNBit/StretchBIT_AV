"""Транзакция ZIP. Все пути выводятся из редакции, а не из аргументов пользователя."""
import hashlib
import json
import os
import uuid
from pathlib import Path

import appinfo
import archive_runtime as runtime
import archive_setup
import archive_windows as windows
import deployment
import privatefiles
import programfiles
import trustseal
import winacl
from diag import consent, release
from updatecheck import version_key

OWNER = "archive-owner.json"
INVENTORY = "installed-manifest.json"
JOURNAL = "archive-change.json"
DATABASES = ("signatures/feeds", "signatures/netfeeds", "signatures/rules/community")
MUTABLE = ("quarantine_data", "logs", "reports", "cache", "journal", "vpn_profiles", *DATABASES)
SUFFIXES = ("", "-retry", "-protected")


def roots(data):
    base = deployment.archive_base(data)
    return [base.with_name(base.name + s) for s in SUFFIXES]


def checked_dir(path):
    privatefiles._check_path(path)
    if not path.is_dir() or winacl._problem(path, winacl.FOLDER_MASK, "папки установки"):
        raise PermissionError(f"Недоверенная папка {path.name}")


def read(path):
    privatefiles._check_path(path)
    if path.stat().st_size > deployment.MAX_MANIFEST or not winacl.admin_only(path)[0]:
        raise PermissionError(f"Нельзя доверять файлу {path.name}")
    return path.read_bytes()


def write(path, data):
    temporary = path.with_name(uuid.uuid4().hex + ".tmp")
    programfiles.write_new(temporary, json.dumps(data, ensure_ascii=False).encode())
    os.replace(temporary, path)


def verify_release(root, data):
    if appinfo.REPORTS_URL:
        release.verify(root, appinfo.REPORTS_URL, data["version"], data["edition"],
                       appinfo.REPORTS_PUBLIC_KEY, lambda: False)


def owned(root):
    state = runtime.data_dir(root)
    if not state.exists():
        return None
    checked_dir(state)
    if not (state / OWNER).exists():
        return None
    info = json.loads(read(state / OWNER))
    if (not isinstance(info, dict) or info.get("root") != str(root)
            or not deployment.SHA256.fullmatch(str(info.get("manifest", "")))):
        raise PermissionError("Не удалось подтвердить владельца прежней установки.")
    if info.get("issuer", appinfo.REPORTS_PUBLIC_KEY) != appinfo.REPORTS_PUBLIC_KEY:
        raise PermissionError("Издатель обновления не совпадает с издателем прежней установки.")
    return info


def previous(root, data):
    """Старый ключ одноразовый. Сверяем отпечаток старой описи в защищённом ProgramData."""
    info = owned(root)
    if not root.exists():
        return None
    checked_dir(root)
    if deployment.installed_with_service(root):
        raise PermissionError("Каталог занят установкой Inno Setup.")
    state = runtime.data_dir(root)
    for path in (state / INVENTORY, root / deployment.MANIFEST, root / "archive-files.json"):
        if not path.exists():
            continue
        try:
            old = deployment._metadata(read(path), legacy=path.name == "archive-files.json"
                                       and path.parent == root, previous=True)
        except ValueError:
            continue
        if old["edition"] != data["edition"] or not isinstance(old["version"], str) or not version_key(old["version"]):
            raise ValueError("Неверная редакция или версия прежней копии.")
        if info and info["manifest"] == deployment.manifest_id(old):
            return old
        if not info and (old == data or (appinfo.REPORTS_PUBLIC_KEY and release.FILE in old["files"])):
            # Прерванная настройка до записи владельца. Одной описи на диске недостаточно.
            verify_release(root, old)
            if old != data:
                signed = json.loads(read(root / release.FILE))["files"]
                if signed != {k: v for k, v in old["files"].items()
                              if k not in (release.FILE, "app/install-mode.json")}:
                    raise ValueError("Состав прерванной установки не совпадает с паспортом.")
            return old
    raise PermissionError("В папке обнаружена неподтверждённая установка. Файлы сохранены.")


def choose(data, tasks):
    found = []
    for root in roots(data):
        registered = windows.owned_task(root, tasks)
        info = owned(root)
        if registered and not info:
            raise PermissionError("Найдена задача без защищённой записи владельца. Она не изменена.")
        if registered or root.exists() or (runtime.data_dir(root) / JOURNAL).exists():
            found.append((registered, root))
    if len(found) > 1:
        active = [r for registered, r in found if registered or (r / deployment.READY_FILE).exists()
                  or (runtime.data_dir(r) / JOURNAL).exists()]
        if len(active) != 1:
            raise RuntimeError("Найдено несколько установок одной редакции. Автоматическая замена отменена.")
        return active[0]
    if found:
        return found[0][1]
    # После удаления сохранившийся карантин относится к прежнему пути.
    return next((r for r in roots(data) if (runtime.data_dir(r) / "saved").exists()), roots(data)[0])


def action(data, old, recover):
    if recover:
        return "Восстановить"
    if not old:
        return "Установить"
    new, before = version_key(data["version"]), version_key(old["version"])
    if new < before:
        return "Понизить версию"
    if new > before:
        return "Обновить"
    return "Восстановить" if old == data else "Заменить сборку"


def carry(source, target, names=MUTABLE):
    for name in names:
        src, dst = source / "app" / name, target / "app" / name
        privatefiles._check_path(src)
        if not src.exists():
            continue
        checked_dir(src)
        privatefiles._check_path(dst)
        if not dst.parent.exists():
            dst.parent.mkdir(parents=True)
        if dst.exists():
            checked_dir(dst)
            dst.rmdir()  # только пустой каталог
        src.rename(dst)


def discard(root, data):
    """Удаляем только совпадающие файлы поставки. Неизвестные данные остаются."""
    if not root.exists():
        return
    checked_dir(root)
    files = dict(data["files"])
    folders = set()
    for name, digest in files.items():
        path = root / deployment.relative_file(name)
        privatefiles._check_path(path)
        folders.update(path.relative_to(root).parents)
        if not path.is_file():
            continue
        with programfiles.locked_input(path, root) as (stream, _):
            matches = hashlib.file_digest(stream, "sha256").hexdigest() == digest
        if matches:
            path.unlink()
    for name in (deployment.MANIFEST, deployment.READY_FILE, deployment.PENDING_FILE,
                 windows.STOP, "archive-host.pid", "archive-options.json"):
        path = root / name
        privatefiles._check_path(path)
        path.unlink(missing_ok=True)
    for sub in sorted(folders, key=lambda x: -len(x.parts)):
        try:
            (root / sub).rmdir()
        except OSError:
            pass


def check_conflicts(data):
    from service import scm
    service = "StretchBITService" + ("-test" if data["edition"] == "test" else "")
    if runtime.conflicting_service() or scm.query(service):
        raise RuntimeError("Обнаружена служба StretchBIT. Сначала удалите конфликтующую установку через Windows.")
    other = {"edition": "test" if data["edition"] == "release" else "release"}
    inventory = windows.tasks()
    if any(deployment.task_name(r).lower() in inventory for r in roots(other)):
        raise RuntimeError("У другой редакции уже настроена задача защиты. Две защиты одновременно не запускаются.")


def owner(root, data):
    return {"root": str(root), "manifest": deployment.manifest_id(data), "issuer": appinfo.REPORTS_PUBLIC_KEY}


class Change:
    def __init__(self, source, data, root):
        self.source, self.data, self.root = source, data, root
        self.state = runtime.data_dir(root)
        self.journal = self.state / JOURNAL
        self.saved = self.state / "saved"

    def restore(self):
        record = json.loads(read(self.journal))
        token = uuid.UUID(hex=record["id"]).hex
        backup = self.root.with_name(self.root.name + ".backup-" + token)
        new = self.root.with_name(self.root.name + ".new-" + token)
        old = record["old"]
        if record.get("committed"):
            if backup.exists():
                discard(backup, old)
            self.journal.unlink()
            return
        if backup.exists() or not old:
            if self.root.exists():
                windows.stop(self.root)
                windows.delete_task(self.root)
                destination = backup if old else self.saved
                if destination.exists():
                    carry(self.root, destination)
                discard(self.root, record["new"])
                if self.root.exists():
                    self.root.rename(self.root.with_name(self.root.name + ".retained-" + token))
            if backup.exists():
                backup.rename(self.root)
        if new.exists():
            discard(new, record["new"])
        if old:
            (self.root / windows.STOP).unlink(missing_ok=True)
            write(self.state / OWNER, owner(self.root, old))
            write(self.state / INVENTORY, old)
            if record["task"]:
                if windows.owned_task(self.root, windows.tasks()):
                    runtime._task_command(["/Run", "/TN", deployment.task_name(self.root)], "Ядро не перезапущено")
                else:
                    runtime.register_task(self.root, self.state)
            if old.get("setup"):
                windows.register(self.root, old)
        else:
            windows.register(self.root, record["new"], remove=True)
            if record["owner"]:
                write(self.state / OWNER, record["owner"])
            else:
                (self.state / OWNER).unlink(missing_ok=True)
            (self.state / INVENTORY).unlink(missing_ok=True)
        self.journal.unlink()

    def install(self, options, sid, progress, confirm=None):
        root, data = self.root, self.data
        check_conflicts(data)
        trustseal.ensure_root()
        archive_setup._closed_dir(self.state)
        if self.journal.exists():
            progress(4, "Восстановление прерванной установки")
            self.restore()
        old = previous(root, data)
        has_task = windows.owned_task(root, windows.tasks())
        token = uuid.uuid4().hex
        backup = root.with_name(root.name + ".backup-" + token)
        new = root.with_name(root.name + ".new-" + token)
        prior_owner = owned(root)
        if has_task and not prior_owner:
            raise PermissionError("Не подтверждён владелец задачи ядра.")
        record = {"old": old, "new": data, "task": has_task, "id": token, "owner": prior_owner}
        if not old and not self.saved.exists():
            programfiles.mkdir(self.saved)
            programfiles.mkdir(self.saved / "app")
        if not old:
            checked_dir(self.saved)
            checked_dir(self.saved / "app")
        progress(7, "Подготовка защищённой копии")
        archive_setup.copy_package(self.source, new, data, progress)
        write(self.journal, record)
        try:
            progress(50, "Завершение работы предыдущей версии")
            if old or has_task:
                windows.stop(root, legacy=not old or not old.get("setup"))
                windows.delete_task(root)
            if old:
                root.rename(backup)
            new.rename(root)
            carry(backup if old else self.saved, root)
            progress(65, "Настройка фонового ядра")
            write(self.state / OWNER, owner(root, data))
            write(self.state / INVENTORY, data)
            write(root / "archive-options.json", {"sid": sid, "flags": options, "id": token,
                                                  "revision": consent.revision()})
            programfiles.publish_acl(root / "archive-options.json")
            archive_setup.finalize(root, confirm)
            progress(91, "Регистрация удаления в Windows")
            windows.register(root, data)
            record["committed"] = True
            write(self.journal, record)
        except Exception:
            progress(94, "Возврат предыдущей версии")
            self.restore()
            raise
        self.restore()  # после фиксации удаляется только прежняя поставка
        progress(100, "Ядро подключено. Запуск StretchBIT")

    def remove(self, options, release_user, progress, parent=None):
        root = self.root
        if previous(root, self.data) != self.data or not owned(root):
            raise PermissionError("Не удалось подтвердить удаляемую копию.")
        progress(15, "Завершение работы StretchBIT")
        registered = windows.owned_task(root, windows.tasks())
        try:
            windows.stop(root, ignore_pid=parent)
            release_user(options)
            progress(45, "Остановка задачи защиты")
            windows.detach(root)
            windows.delete_task(root)
        except Exception:
            (root / windows.STOP).unlink(missing_ok=True)
            if registered and windows.owned_task(root, windows.tasks()):
                runtime._task_command(["/Run", "/TN", deployment.task_name(root)], "Ядро не перезапущено")
            raise
        if not self.saved.exists():
            programfiles.mkdir(self.saved)
            programfiles.mkdir(self.saved / "app")
        checked_dir(self.saved)
        checked_dir(self.saved / "app")
        progress(60, "Перенос защищённых данных")
        carry(root, self.saved, ("quarantine_data",))
        if options & 2:
            carry(root, self.saved, ("logs", "reports"))
        else:
            for name in ("logs", "reports"):
                remove_directory(root / "app" / name)
            (self.state / "archive-host.log").unlink(missing_ok=True)
        for name in ("cache", *DATABASES):
            remove_directory(root / "app" / name)
        if not options & 1:
            (self.state / "config.json").unlink(missing_ok=True)
        progress(82, "Удаление компонентов программы")
        discard(root, self.data)
        if root.exists():
            root.rename(root.with_name(root.name + ".retained-" + uuid.uuid4().hex))
        windows.register(root, self.data, remove=True)
        for name in (INVENTORY, "launcher-task.xml"):
            (self.state / name).unlink(missing_ok=True)
        progress(100, "Удаление завершено")


def remove_directory(path: Path):
    import shutil
    privatefiles._check_path(path)
    if path.exists():
        for item in path.rglob("*"):
            privatefiles._check_path(item)
        shutil.rmtree(path)
