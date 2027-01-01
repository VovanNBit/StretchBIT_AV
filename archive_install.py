"""Транзакция ZIP. Все пути выводятся из редакции, а не из аргументов пользователя."""
import hashlib
import json
import os
import time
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
        windows.rename_folder(src, dst)


DRIVER = "app/native/windivert/WinDivert64.sys"


def unlink_driver(path, root, data):
    """Только уже проверенный файл в выведенной из эксплуатации копии."""
    for attempt in range(3):
        try:
            path.unlink()
            return False
        except OSError as error:
            if getattr(error, "winerror", None) not in (5, 32, 33):
                raise
            if attempt < 2:
                time.sleep(0.15)
                continue
            base, _, suffix = root.name.partition(".")
            kind, _, token = suffix.partition("-")
            if (root.with_name(base) not in roots(data) or kind not in ("backup", "retired", "new")
                    or len(token) != 32 or any(c not in "0123456789abcdef" for c in token)
                    or path != root / DRIVER or not winacl.admin_only(path)[0]):
                raise
            windows.delete_on_reboot(path)
            return True


def discard(root, data):
    """Удаляем только совпадающие файлы поставки. Неизвестные данные остаются."""
    if not root.exists():
        return
    checked_dir(root)
    files = dict(data["files"])
    folders = set()
    pending = None
    for name, digest in files.items():
        path = root / deployment.relative_file(name)
        privatefiles._check_path(path)
        folders.update(path.relative_to(root).parents)
        if not path.is_file():
            continue
        with programfiles.locked_input(path, root) as (stream, _):
            matches = hashlib.file_digest(stream, "sha256").hexdigest() == digest
        if matches:
            if name == DRIVER:
                if unlink_driver(path, root, data):
                    pending = path
            else:
                path.unlink()
    for name in (deployment.MANIFEST, deployment.READY_FILE, deployment.PENDING_FILE,
                 windows.STOP, "archive-host.pid", "archive-options.json"):
        path = root / name
        privatefiles._check_path(path)
        path.unlink(missing_ok=True)
    for sub in sorted(folders, key=lambda x: -len(x.parts)):
        directory = root / sub
        if pending and directory == pending.parent and list(directory.iterdir()) == [pending]:
            windows.delete_on_reboot(directory)
            pending = directory
            continue
        try:
            directory.rmdir()
        except OSError:
            pass  # каталог может содержать пользовательские файлы
    return pending is not None


def service_conflict(data):
    from service import scm
    service = "StretchBITService" + ("-test" if data["edition"] == "test" else "")
    return runtime.conflicting_service() or bool(scm.query(service))


def check_conflicts(data, inventory=None):
    if service_conflict(data):
        raise RuntimeError("Обнаружена служба StretchBIT. Сначала удалите конфликтующую установку через Windows.")
    other = {"edition": "test" if data["edition"] == "release" else "release"}
    if inventory is None:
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
        self.notices = []
        self.timings = {}

    def record_stage(self, action, step, status, error=None):
        """Отдельно от файла отката. Пишем лишь в защищённый каталог установки."""
        try:
            checked_dir(self.state)
            path = self.state / "archive-setup.json"
            rows = json.loads(read(path)) if path.exists() else []
            row = dict(time=int(time.time()), action=action, step=step, status=status,
                       version=self.data["version"], edition=self.data["edition"])
            if self.timings and status != "running":
                row["timings_ms"] = self.timings
            if error is not None:
                row.update(error=type(error).__name__, code=getattr(error, "winerror", None)
                           or getattr(error, "errno", None))
                cleanup = getattr(error, "cleanup_error", None)
                if cleanup:
                    row.update(cleanup_error=type(cleanup).__name__, cleanup_code=getattr(cleanup, "winerror", None)
                               or getattr(cleanup, "errno", None))
            write(path, rows[-127:] + [row])
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            # Сбой диагностики не должен прервать установку или помешать откату.
            return

    def maintain(self, action, operation, progress, *, keep_log=True):
        last = "Проверка"
        started = time.perf_counter_ns()

        def elapsed():
            nonlocal started
            now = time.perf_counter_ns()
            self.timings[last] = self.timings.get(last, 0) + (now - started) // 1_000_000
            started = now

        def report(step, title):
            nonlocal last
            if last != title:
                elapsed()
                self.record_stage(action, title, "running")
                last = title
            progress(step, title)

        try:
            self.record_stage(action, "Проверка", "started")
            operation(report)
        except Exception as error:
            elapsed()
            self.record_stage(action, last, "failed", error)
            raise
        elapsed()
        if keep_log:
            self.record_stage(action, last, "warning" if self.notices else "ok")
        else:
            try:
                checked_dir(self.state)
                (self.state / "archive-setup.json").unlink(missing_ok=True)
            except OSError:
                self.notices.append("Не удалось удалить журнал мастера ZIP.")

    def retire(self, directory, data):
        # Ошибка уборки изолированной копии не отменяет проверку нового ядра.
        try:
            if discard(directory, data):
                self.notices.append("Windows удалит занятый драйвер прежней копии при перезагрузке.")
        except OSError as error:
            self.record_stage("Очистка", "Удаление старой копии", "warning", error)
            self.notices.append(f"Не удалось полностью очистить {directory}. Перезагрузите компьютер.\n{error}")

    def committed(self):
        return self.journal.exists() and json.loads(read(self.journal)).get("committed") is True

    def restore(self, *, just_installed=False):
        record = json.loads(read(self.journal))
        token = uuid.UUID(hex=record["id"]).hex
        backup = self.root.with_name(self.root.name + ".backup-" + token)
        new = self.root.with_name(self.root.name + ".new-" + token)
        old = record["old"]
        if record.get("committed"):
            if not owned(self.root) or previous(self.root, self.data) != record["new"]:
                raise PermissionError("Не удалось подтвердить результат прерванной установки.")
            if old and backup.exists():
                self.retire(backup, old)
            try:
                self.journal.unlink()
            except OSError as error:
                if not just_installed:
                    raise
                self.notices.append(f"Не удалось убрать журнал завершённой установки.\n{error}")
            return
        if backup.exists() or not old:
            if self.root.exists():
                windows.stop(self.root)
                windows.delete_task(self.root)
                destination = backup if old else self.saved
                if destination.exists():
                    carry(self.root, destination)
                retired = self.root.with_name(self.root.name + ".retired-" + token)
                windows.rename_folder(self.root, retired)
                self.retire(retired, record["new"])
            if backup.exists():
                windows.rename_folder(backup, self.root)
        if new.exists():
            self.retire(new, record["new"])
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

    def install(self, options, sid, progress, confirm=None, *, automatic=False):
        root, data = self.root, self.data
        inventory = windows.tasks()
        check_conflicts(data, inventory)
        trustseal.ensure_root()
        archive_setup._closed_dir(self.state)
        if self.journal.exists():
            progress(4, "Восстановление прерванной установки")
            self.restore()
            inventory = windows.tasks()  # восстановление могло изменить планировщик
            check_conflicts(data, inventory)
        old = previous(root, data)
        has_task = windows.owned_task(root, inventory)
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
        try:
            write(self.journal, record)
        except OSError:
            self.retire(new, data)
            raise
        try:
            progress(50, "Завершение работы предыдущей версии")
            if old or has_task:
                windows.stop(root, legacy=not old or not old.get("setup"))
                windows.delete_task(root)
            if old:
                windows.rename_folder(root, backup)
            windows.rename_folder(new, root)
            carry(backup if old else self.saved, root)
            progress(65, "Настройка фонового ядра")
            write(self.state / OWNER, owner(root, data))
            write(self.state / INVENTORY, data)
            write(root / "archive-options.json", {"sid": sid, "flags": options, "id": token,
                                                  "revision": consent.revision(), "automatic": automatic})
            programfiles.publish_acl(root / "archive-options.json")
            archive_setup.finalize(root, confirm, progress)
            progress(91, "Регистрация удаления в Windows")
            windows.register(root, data)
            record["committed"] = True
            write(self.journal, record)
        except Exception:
            progress(94, "Возврат предыдущей версии")
            self.restore()
            raise
        self.restore(just_installed=True)  # после фиксации удаляется только прежняя поставка
        progress(100, "Ядро подключено. Запуск StretchBIT")

    def remove(self, options, release_user, progress, parent=None):
        root = self.root
        if previous(root, self.data) != self.data or not owned(root):
            raise PermissionError("Не удалось подтвердить удаляемую копию.")
        if self.journal.exists():
            if not self.committed():
                raise RuntimeError("Сначала восстановите прерванную установку с помощью ZIP.")
            self.restore()
        progress(15, "Завершение работы StretchBIT")
        registered = windows.owned_task(root, windows.tasks())
        if not self.saved.exists():
            programfiles.mkdir(self.saved)
        checked_dir(self.saved)
        if not (self.saved / "app").exists():
            programfiles.mkdir(self.saved / "app")
        checked_dir(self.saved / "app")
        retired = root.with_name(root.name + ".retired-" + uuid.uuid4().hex)
        moved = False
        preserved = ("quarantine_data", "logs", "reports") if options & 2 else ("quarantine_data",)
        transferred = []
        try:
            windows.stop(root, ignore_pid=parent)
            release_user(options)
            progress(45, "Остановка задачи защиты")
            windows.rename_folder(root, retired)
            moved = True
            progress(60, "Перенос защищённых данных")
            for name in preserved:
                if (retired / "app" / name).exists():
                    carry(retired, self.saved, (name,))
                    transferred.append(name)
            windows.detach(root)
            windows.delete_task(root)
        except Exception:
            if moved:
                carry(self.saved, retired, transferred)
                windows.rename_folder(retired, root)
            (root / windows.STOP).unlink(missing_ok=True)
            if registered and windows.owned_task(root, windows.tasks()) and not runtime.conflicting_service():
                runtime._task_command(["/Run", "/TN", deployment.task_name(root)], "Ядро не перезапущено")
            raise
        windows.register(root, self.data, remove=True)
        if not options & 2:
            for name in ("logs", "reports"):
                remove_directory(retired / "app" / name)
            (self.state / "archive-host.log").unlink(missing_ok=True)
        for name in ("cache", *DATABASES):
            remove_directory(retired / "app" / name)
        if not options & 1:
            (self.state / "config.json").unlink(missing_ok=True)
        progress(82, "Удаление компонентов программы")
        self.retire(retired, self.data)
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
