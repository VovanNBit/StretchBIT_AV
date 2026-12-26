"""Одна проверка Windows без pytest, настроек приложения и входных путей."""
from pathlib import Path
import sys
import tempfile


class MissingPrivilege(Exception):
    """Windows отказала именно в праве создания символической ссылки."""


def check_link(folder):
    from service import scopedfs as fs

    target = folder / "target"
    target.mkdir()
    link = folder / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            raise MissingPrivilege("WinError 1314: нет права создания символической ссылки") from error
        raise
    with fs.owned(fs.open_directory(folder)) as original, fs.owned(fs.reopen(original, 1, directory=True)) as root:
        # Положительный контроль: родительский дескриптор позволяет открыть обычный каталог.
        with fs.owned(fs.child(root, "target", 1, directory=True)):
            pass
        try:
            handle = fs.child(root, "link", 1, directory=True)
        except PermissionError:
            return
        except OSError as error:
            if getattr(error, "winerror", None) in (681, 4395):  # STOPPED_ON_SYMLINK / REPARSE_POINT_ENCOUNTERED
                return
            raise
        with fs.owned(handle):
            raise AssertionError("Открыта запрещённая ссылка")


if __name__ == "__main__":
    if len(sys.argv) != 1 or sys.platform != "win32":
        sys.exit(2)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    try:
        with tempfile.TemporaryDirectory(prefix="stretchbit-link-") as temp:
            check_link(Path(temp))
    except MissingPrivilege:
        sys.exit(3)
