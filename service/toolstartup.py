"""Общая папка автозагрузки: фиксированный корень, проверенный handle и CREATE_NEW."""
import hashlib
import os
import uuid
import struct
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

LIMIT = 64 * 1024 * 1024


def root():
    from usercontext import known_folder
    return known_folder("82A5EA35-D9CD-47C5-9629-E15D2F714E6E")


def parent_safe(path):
    if os.path.normcase(os.path.abspath(path.parent)) != os.path.normcase(os.path.abspath(root())):
        raise PermissionError("Объект находится не в общей папке автозагрузки")
    from service.toolops import _trusted_parent
    _trusted_parent(path)


def digest(stream):
    if os.fstat(stream.fileno()).st_size > LIMIT:
        raise PermissionError("Для большого файла автозагрузки нужен отдельный административный доступ")
    return hashlib.file_digest(stream, "sha256").hexdigest()


def state(path: Path):
    import programfiles
    parent_safe(path)
    if not path.exists():
        return "missing"
    with programfiles.locked_input(path, root()) as (stream, _):
        return digest(stream)


@contextmanager
def read_root():
    """Чтение фиксированного корня: handles без reparse, но без требований к правам записи.

    Проверки parent_safe остаются у изменения/отката. Для чтения не требуется, чтобы
    каждый предок запрещал обычным пользователям все варианты записи.
    """
    from service import scopedfs as fs, winapi
    folder = Path(root())
    if not folder.is_absolute() or len(folder.drive) != 2 or folder.drive[1] != ":" or \
            any(":" in part for part in folder.parts[1:]):
        raise PermissionError("Общая автозагрузка должна находиться на локальном диске")
    with fs.owned(fs.open_directory(Path(folder.anchor))) as drive:
        fs.local_path(drive)
        current = fs.duplicate(drive)
        try:
            for part in folder.parts[1:]:
                following = fs.child(current, part, 1, directory=True)
                winapi.close(current)
                current = following
            actual = fs.local_path(current)
            if os.path.normcase(str(actual)) != os.path.normcase(str(folder)):
                raise PermissionError("Корень общей автозагрузки изменился")
            yield folder, current
        finally:
            winapi.close(current)


def collect():
    from autoruns.model import Entry
    from usbguard.scan import parse_lnk
    from service import scopedfs as fs
    rows = []
    try:
        with read_root() as (folder, handle):
            for node in islice(fs.entries(handle), 512):
                name, attrs = node["name"], node["attrs"]
                if name.lower() == "desktop.ini":
                    continue
                path = folder / name  # Для отображения; открытие — относительно handle.
                if attrs & fs.REPARSE:
                    rows.append(Entry("startup", name, "Автозагрузка (все пользователи)", str(path),
                                      extra={"file": str(path)},
                                      flags=["Ссылка: системное ядро не открывает её цель"]))
                    continue
                if attrs & fs.DIRECTORY:
                    continue
                command, exe, flags = str(path), str(path), []
                if path.suffix.lower() == ".lnk":
                    try:
                        with fs.owned(fs.child(handle, name)) as child:
                            link = parse_lnk(fs.read(child, 1024 * 1024))
                        exe = link.target
                        command = f'"{exe}" {link.arguments}' if exe else str(path)
                    except (OSError, ValueError, struct.error) as error:
                        exe = ""
                        flags.append(f"Не удалось прочитать ярлык: {error}")
                rows.append(Entry("startup", name, "Автозагрузка (все пользователи)", command,
                                  exe=exe, extra={"file": str(path)}, flags=flags))
    except FileNotFoundError:
        return rows
    return rows


def disable(job, item):
    import privatefiles
    import programfiles
    from service import winapi
    from recovery import journal
    path = Path(item.value["extra"]["file"])
    parent_safe(path)
    with programfiles.locked_input(path, root(), deleting=True) as (stream, handle):
        expected = digest(stream)
        if expected != item.stamp:
            raise ValueError("Файл автозапуска изменился; обновите список")
        stream.seek(0)
        privatefiles.protect_directory(journal.BACKUP_DIR, system_only=True)
        folder = journal.BACKUP_DIR / uuid.uuid4().hex
        programfiles.mkdir(folder)
        backup = folder / "startup.bin"
        with programfiles.output(backup) as out:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                out.write(chunk)
        if handle is None:
            path.unlink()
        else:
            winapi.delete_by_handle(handle)
    journal.log_action(f"Файл общей автозагрузки {path.name} сохранён и удалён", "tool.startup",
                       {"tool_owner": job.owner[0], "source": str(path), "backup": str(backup),
                        "sha256": expected, "tool_admin_undo": False,
                        "entry_key": f"{item.value['kind']}|{item.value['location']}|{item.value['name']}"})
    return "Файл убран из общей автозагрузки; резервная копия сохранена в защищённом журнале"


def undo(data):
    import programfiles
    from recovery import journal
    from service.toolops import _trusted_file
    path, backup = Path(data["source"]), Path(data["backup"])
    parent_safe(path)
    if not backup.is_relative_to(journal.BACKUP_DIR):
        raise PermissionError("Резервная копия находится вне служебного журнала")
    _trusted_file(backup)
    with programfiles.locked_input(backup, journal.BACKUP_DIR) as (stream, _):
        if digest(stream) != data["sha256"]:
            raise ValueError("Резервная копия автозапуска изменена")
        stream.seek(0)
        with programfiles.output(path) as out:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                out.write(chunk)
    programfiles.publish_acl(path)
    return "Файл общей автозагрузки восстановлен без перезаписи посторонних файлов"
