"""Версия сборки: test (тестовая) или release (релизная).

Тестовая: подробный журнал (DEBUG), кнопки «✓ Исправно» и «✎ Комментарий», страница
«Тестирование». Релизная: журнал INFO, кнопок нет, но отклонения функций от проверенной
версии всё равно пишутся в журнал как ошибки.

Собранная программа читает файл edition.txt рядом с модулями (его пишет dev_tools/build_release.py);
запуск из исходников (python gui.py) — всегда тестовая.
"""
import sys
from pathlib import Path

from appinfo import APP_NAME

TEST, RELEASE = "test", "release"
FILE = "edition.txt"
DIST_MARKER = ".stretchbit-developer"
_edition: str | None = None


def edition() -> str:
    global _edition
    if _edition is None:
        _edition = TEST
        if getattr(sys, "frozen", False):
            try:
                text = (Path(sys._MEIPASS) / FILE).read_text(encoding="utf-8").strip().lower()
                _edition = TEST if text == TEST else RELEASE
            except OSError:
                _edition = RELEASE  # нет файла — безопаснее релизная
    return _edition


def is_test() -> bool:
    return edition() == TEST


def _developer_project() -> Path | None:
    """Рабочая копия для общих списков. Никаких путей из профиля, cwd или маркера."""
    if not getattr(sys, "frozen", False):
        return Path(__file__).resolve().parents[1]
    if not is_test():
        return None
    from deployment import installed_with_service
    folder = Path(sys.executable).resolve().parent
    if (folder.name != f"{APP_NAME}-test" or folder.parent.name != "dist"
            or Path(sys._MEIPASS).resolve() != folder / "app"
            or not (folder / DIST_MARKER).is_file() or installed_with_service(folder)):
        return None
    project = folder.parent.parent
    if not all((project / name).is_file() for name in ("dev_tools/build_release.py", "dev_tools/dev_gui.py")):
        return None
    return project


# Выбираем один раз при запуске. Режим Test сам по себе даёт только инструменты диагностики.
_PROJECT = _developer_project()
DATA_ROOT = _PROJECT or Path(__file__).resolve().parents[1]


def edits_project() -> bool:
    return _PROJECT is not None and is_test()


def title() -> str:
    return "тестовая" if is_test() else "релизная"
