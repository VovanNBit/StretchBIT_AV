"""Единая обработка необязательной сборки и явно выбранного worker."""
import os
from pathlib import Path

import pytest


def require_worker(default):
    if os.name != "nt":
        pytest.skip("worker требует Windows")
    override = os.environ.get("STRETCHBIT_ANALYSIS_WORKER")
    path = Path(default if override is None else override)
    if not path.is_file():
        if override is not None:
            pytest.fail(f"STRETCHBIT_ANALYSIS_WORKER указывает на отсутствующий файл: {path}")
        pytest.skip(f"нет worker: {path.parent.name}/{path.name}")
    return path
