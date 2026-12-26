"""Общие настройки тестов."""
from contextlib import ExitStack
import logging
from pathlib import Path
import sys
import tempfile

import pytest

# Пути вычисляются при импорте. Изолируем профиль и ключи ещё до сбора тестов,
# в том числе при запуске напрямую из IDE без dev_tools/check.py.
_session = ExitStack()
_patch = _session.enter_context(pytest.MonkeyPatch.context())


def _temp(prefix):
    return _session.enter_context(tempfile.TemporaryDirectory(prefix=prefix))


_patch.setenv("STRETCHBIT_CONFIG_DIR", _temp("sbit-config-"))
_patch.setenv("STRETCHBIT_SEAL_DIR", _temp("sbit-seal-"))

from diag import log as _diag_log  # noqa: E402

_logs = Path(_temp("sbit-logs-"))
_patch.setattr(_diag_log, "LOG_DIR", _logs)
_patch.setattr(_diag_log, "LOG_FILE", _logs / "app.log")


def _close_test_logs():
    # Windows не даст удалить открытые журналы. Закрываем только свои обработчики.
    for handler in list(_diag_log.log.handlers):
        if isinstance(handler, logging.FileHandler) and Path(handler.baseFilename).parent == _logs:
            _diag_log.log.removeHandler(handler)
            handler.close()


def pytest_configure(config):
    _session.callback(_close_test_logs)
    config.add_cleanup(_session.close)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    # Учитываем и косвенные зависимости от фикстур до фильтрации pytest -m.
    for item in items:
        fixtures = set(getattr(item, "fixturenames", ()))
        if fixtures & {"worker", "worker_path", "observer"}:
            item.add_marker("experiment" if item.path.stem == "test_native_nonfp_pilot" else "native")
        if fixtures & {"probe", "audit_rules"}:
            item.add_marker("optional")


# Запущенная служба установленной версии (StretchBITService-test) приостанавливает нити
# процесса pytest, если тесты читают файлы с «секретными» именами (приманки, Login Data):
# процесс зависает на первом же долгом time.sleep и прогон кажется сломанным. Не баг
# тестов — так работает защита от стилеров. Служба останавливается с правами администратора.
try:
    import psutil
    for _p in psutil.process_iter(["name"]):
        if (_p.info.get("name") or "").lower() == "stretchbit.exe":
            print("\nВНИМАНИЕ: запущена StretchBIT.exe — служба программы может "
                  "приостановить тесты (приманки, стилер-охрана) и прогон зависнет. "
                  "Остановите её с правами администратора: "
                  "sc stop StretchBITService-test\n", file=sys.stderr, flush=True)
            break
except Exception:  # noqa: BLE001, S110 — psutil недоступен: предупреждение не критично
    pass


@pytest.fixture(params=[
    pytest.param(False, id="local"),
    pytest.param(True, id="community", marks=pytest.mark.optional),
])
def rule_sample(request, tmp_path):
    """Локальный пример проверяет политику всегда. Сторонний файл проверяется отдельно."""
    def sample(relative, source):
        if request.param:
            path = Path(__file__).resolve().parents[1] / "signatures/rules/community" / relative
            if not path.is_file():
                pytest.skip(f"Не скачано стороннее правило YARA: {relative}")
        else:
            path = tmp_path / Path(relative).name
            path.write_text(source, encoding="utf-8")
        return path
    return sample


@pytest.fixture(autouse=True)
def _free_widgets():
    """После теста виджеты удаляются, пока QApplication жив: без этого PySide6 изредка
    падает (access violation) при завершении процесса, если окна дожили до финализации
    интерпретатора. Без QApplication (чистые тесты) — ничего не делает."""
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication
    yield
    app = QApplication.instance()
    if app is None:
        return
    for widget in QApplication.topLevelWidgets():
        widget.deleteLater()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


@pytest.fixture(autouse=True)
def _separate_release_overrides(tmp_path_factory, monkeypatch):
    """В исходниках общие исключения пишутся в проект. Для тестов подменяем файл."""
    from scanner import overrides
    folder = tmp_path_factory.mktemp("release_overrides")
    monkeypatch.setattr(overrides, "RELEASE_FILE", folder / "release_overrides.json")
    monkeypatch.setattr(overrides, "_cache", None)
    # отчёт о работе (reports/activity/events.jsonl) — тоже не настоящий
    from recovery import activity
    activity_dir = tmp_path_factory.mktemp("activity")
    monkeypatch.setattr(activity, "ACTIVITY_DIR", activity_dir)
    monkeypatch.setattr(activity, "EVENTS_FILE", activity_dir / "events.jsonl")
    from scanner import whitelist
    whitelist.forget_trusted()  # доверенные хэши помнятся 2 с: тесты друг другу не мешают
