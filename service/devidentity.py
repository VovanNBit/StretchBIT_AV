"""Идентичность Python dev-ядра: kernel image, а не перенаправляющий EXE venv."""
import os
import sys
from pathlib import Path


def images():
    from service import winapi
    actual = winapi.process_image(os.getpid())
    path = Path(actual or sys.executable)
    paths = {str(path)}
    if path.name.lower() in ("python.exe", "pythonw.exe"):
        paths.update(str(path.with_name(name)) for name in ("python.exe", "pythonw.exe"))
    return frozenset(os.path.normcase(os.path.abspath(value)) for value in paths)
