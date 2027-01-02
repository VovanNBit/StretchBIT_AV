"""Регрессии v3. Синтетические события, без отправки, запросов CIM или запуска мастера."""
import io
import json
import logging
import os
import sys
import zipfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from diag import bundle, crash, events, log, specs, support, telemetry


def unpack(kind, rows):
    blob, meta = support.archive(kind, rows)
    assert meta["schema"] == 3
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        return [json.loads(line) for line in archive.read("events.jsonl").splitlines()]


def test_alert_is_not_an_error():
    def _on_stealer_event():
        return telemetry.ui_event("threat", sys._getframe())

    record = logging.getLogger("sbit.app").makeRecord(
        "sbit.app", logging.WARNING, "protection.py", 10, "SECRET", (), None,
        func="_on_stealer_event", extra=_on_stealer_event())
    row = support.summary(record)
    assert row["event"] == "ALERT_CREDENTIALS" and row["stage"] == "monitor"
    assert row["function"] == "_on_stealer_event" and "SECRET" not in str(row)
    for kind in ("essential", "crash"):
        assert not unpack(kind, [row, dict(row, level="ERROR")])
    assert not support.valid_record(row, "vpn").get("event")


def test_exception_and_minimal_export(monkeypatch):
    monkeypatch.setattr(specs, "cached", lambda: pytest.fail("нет согласия на оборудование"))
    exc = PermissionError("SECRET")
    exc.winerror = 5
    record = logging.LogRecord("sbit.app", logging.ERROR, "gui.py", 123, "SECRET", (),
                               (PermissionError, exc, None), "main")
    row = support.summary(record)
    assert row["event"] == "APP_EXCEPTION" and row["reason"] == "access"
    sent, = unpack("essential", [dict(row, cpu_model="Intel", cores=4, gpu="intel", system_cpu=91)])
    assert sent["site_line"] == 123 and sent["code"] == 5 and sent["module"] == "gui"
    assert "SECRET" not in str(sent) and not set(events.EXTRA_ONLY).intersection(sent)
    sent, = unpack("essential", [dict(row, function="SECRET", module="SECRET", feature="SECRET")])
    assert "SECRET" not in str(sent)


@pytest.mark.parametrize(("name", "model"), [
    ("12th Gen Intel(R) Core(TM) i7-12700H", "Intel-i7-12700H"),
    ("AMD Ryzen 7 7800X3D 8-Core Processor", "AMD-Ryzen-7-7800X3D"),
    ("SECRET", "other")])
def test_hardware_once_without_identifiers(monkeypatch, name, model):
    monkeypatch.setattr(specs, "cached", lambda: {
        "cpu": {"Name": name, "NumberOfCores": 12, "NumberOfLogicalProcessors": 20},
        "computer": {"ram_bytes": 16 * 2**30, "model": "SECRET"},
        "gpu": [{"Name": "NVIDIA SECRET"}], "disks": {"MediaType": "SSD", "FriendlyName": "SECRET"},
        "e_threads": 4, "p_threads": 16})
    sample = dict(level="INFO", time=1, component="app", event="RESOURCE_SAMPLE", system_cpu=15,
                  system_ram=98, children=3, tree_mb=224, feature="scan.file", cpu_model="SECRET")
    first, second = unpack("extra", [sample, sample])
    assert first["cpu_model"] == model and "cpu_model" not in second and "SECRET" not in str(first)
    assert first["gpu"] == "nvidia" and first["disk"] == "ssd" and first["ram_gb"] == 16
    assert first["p_threads"] == 16 and first["threads"] == 20 and first["system_ram"] == 98
    assert second["feature"] == "scan.file" and second["tree_mb"] == 224
    assert not unpack("extra", [dict(sample, level="ERROR")])


def test_context_boundaries_and_whitelist():
    info = dict(level="INFO", time=8, component="app", event="FEATURE_STEP")
    err = dict(info, event="APP_EXCEPTION", level="ERROR")
    rows = [dict(info, time=7), err, info, dict(info, event="APP_START"), dict(info, event="DB_UPDATED"), err]
    result = list(telemetry.extended(rows, 8, 9))
    assert len(result) == 4 and result[-1]["before"] == ["APP_START", "DB_UPDATED"]
    for bad in (["SECRET"], [None], ["DB_UPDATED"]*6, {}, "APP_START"):
        assert "before" not in support.valid_record(dict(result[-1], before=bad))
    assert support.valid_record(result[-1], "essential") is None


def test_merged_log_and_legacy_rotation(tmp_path, monkeypatch):
    root = logging.Logger("sbit")
    monkeypatch.setattr(log, "log", root)
    monkeypatch.setattr(log, "_ready", False)
    monkeypatch.setattr(log, "LOG_FILE", tmp_path / "app.log")
    monkeypatch.setattr(log, "LOG_DIR", tmp_path)
    log.setup(worker=True)
    try:
        root.error("problem")
        root.info("ordinary")
        root.handle(logging.LogRecord("sbit.vpn", logging.ERROR, "", 3, "vpn", (), None))
        log._Console(root.handlers[0]).write("console sample")
    finally:
        for handler in root.handlers:
            handler.close()
    assert "console sample" in (tmp_path / "app.log").read_text(encoding="utf-8")
    assert len(support.records(tmp_path, "essential")) == 1
    assert len(support.records(tmp_path, "extra")) == 2
    assert len(support.records(tmp_path, "vpn")) == 1
    assert not (tmp_path / "important.jsonl").exists()
    (tmp_path / "events.jsonl").rename(tmp_path / "events.jsonl.1")
    (tmp_path / "important.jsonl").write_text('{"time":1,"component":"app","level":"ERROR"}\n')
    assert len(support.records(tmp_path, "essential")) == 2


@pytest.fixture
def test_log(tmp_path, monkeypatch):
    root = logging.Logger("sbit")
    monkeypatch.setattr(log, "log", root)
    monkeypatch.setattr(log, "_ready", False)
    monkeypatch.setattr(log, "LOG_FILE", tmp_path / "app.log")
    monkeypatch.setattr(log, "LOG_DIR", tmp_path)
    monkeypatch.setattr("diag.edition.is_test", lambda: True)
    log.setup(worker=True)
    try:
        yield root
    finally:
        for handler in root.handlers:
            handler.close()


def test_protection_history_stays_in_app_log(test_log, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QListWidget, QListWidgetItem
    from mainwindow import protection

    app = QApplication.instance() or QApplication([])
    logger = logging.Logger("sbit.app")
    logger.parent = test_log
    monkeypatch.setattr(protection, "_dlog", logger)
    window = protection.ProtectionMixin()
    window.protect_log = QListWidget()
    window.on_monitor_event("scanned", "OK: example.txt")
    for kind in ("scanned", "error", "threat"):
        window._on_service_event({"kind": kind, "replay": True, "text": "old"})
    window.add_protect_item(QListWidgetItem("new"), threat=True)
    assert window.protect_log.count() == 5
    assert (tmp_path / "app.log").read_text(encoding="utf-8").count("Журнал защиты") == 5
    lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["level"] for line in lines] == ["WARNING"]
    window.protect_log.close()
    app.processEvents()


@pytest.mark.parametrize(("ms", "level", "grade"), [
    (500, "INFO", "delay"), (686, "INFO", "delay"), (1999, "INFO", "delay"),
    (2000, "WARNING", "warning"), (4999, "WARNING", "warning"),
    (5000, "WARNING", "serious"), (14999, "WARNING", "serious"), (15000, "ERROR", "critical"),
])
def test_freeze_thresholds(test_log, tmp_path, monkeypatch, ms, level, grade):
    logger = logging.Logger("sbit.crash")
    logger.parent = test_log
    monkeypatch.setattr(crash, "log", logger)
    monkeypatch.setattr(crash, "_exit_started", None)
    monkeypatch.setattr("psutil.Process", Mock(side_effect=OSError()))
    watch = object.__new__(crash.FreezeWatch)
    watch._main = 0
    watch._beat = 0.0
    ticks = iter([0, *range(500, ms + 1, 500), ms + 100])
    clock = [0]

    def now():
        clock[0] = next(ticks)
        if clock[0] > ms:
            watch._beat = ms / 1000
        return clock[0] / 1000

    def sleep(_):
        if clock[0] > ms:
            crash._exit_started = 1

    monkeypatch.setattr(crash, "time", SimpleNamespace(monotonic=now, sleep=sleep))
    monkeypatch.setattr(logger, "makeRecord", _timed_record(logger.makeRecord, clock))
    watch._watch()
    last = (tmp_path / "app.log").read_text(encoding="utf-8").splitlines()[-1]
    assert level in last and f"не отвечал {ms} мс" in last
    rows = support.records(tmp_path, "extra")
    if level == "INFO":
        assert not (tmp_path / "events.jsonl").exists()
        return
    assert [r["duration_ms"] for r in rows[:-1]] == [t for t in (2000, 5000, 15000) if t <= ms]
    active, = events.merge_freezes(rows[:-1])
    assert active["event"] == "GUI_FREEZE" and active["level"] == level
    done, = events.merge_freezes(rows)
    assert done["event"] == "GUI_RECOVERED" and done["result"] == "ok"
    assert (done["level"], done["duration_ms"], done["severity"]) == (level, ms, grade)
    assert list(telemetry.extended(rows, 0, 20)) == ([] if level == "ERROR" else [done])


def _timed_record(make_record, clock):
    def create(*args, **kwargs):
        record = make_record(*args, **kwargs)
        record.created = clock[0] / 1000
        return record
    return create


def test_gui_filter_is_scoped_and_respects_consent_boundaries():
    debug = dict(level="DEBUG", time=1, component="app", event="APP_ACTIVITY", module="protection")
    pause = dict(time=2, level="WARNING", component="crash", event="GUI_FREEZE", duration_ms=2000)
    done = dict(pause, event="GUI_RECOVERED", time=6, duration_ms=6000)
    assert not unpack("extra", [debug, dict(pause, duration_ms=560), dict(done, duration_ms=686)])
    assert len(unpack("extra", [dict(debug, module="scanner"), dict(debug, level="WARNING"),
                                dict(debug, event="ALERT_FILE", level="WARNING")])) == 3
    assert list(telemetry.extended([pause, done], 3, 7)) == [done]
    assert len(events.merge_freezes([pause, dict(pause, event="APP_START"), done])) == 3
    assert len(events.merge_freezes([pause, dict(done, time=10)])) == 2


def test_gui_escalation_keeps_context_at_first_error():
    pause = dict(time=3, component="crash", level="WARNING", event="GUI_FREEZE", duration_ms=2000)
    timeout = dict(time=8, component="updater", level="WARNING", event="DB_DOWNLOAD_TIMEOUT")
    error = dict(pause, time=16, level="ERROR", duration_ms=15000)
    done = dict(error, time=20, event="GUI_RECOVERED", duration_ms=19000)
    sent, context = telemetry.extended([pause, timeout, error, done], 0, 30)
    assert sent == timeout and context["event"] == "ERROR_CONTEXT"
    assert context["time"] == 16 and context["before"] == ["DB_DOWNLOAD_TIMEOUT"]


def test_archive_log_and_safe_bundle(tmp_path, monkeypatch):
    import archive_install
    import archive_runtime
    monkeypatch.setattr(archive_runtime, "data_dir", lambda root=None: tmp_path)
    monkeypatch.setattr(archive_install, "checked_dir", lambda folder: None)
    monkeypatch.setattr(archive_install, "read", lambda p: p.read_bytes())
    monkeypatch.setattr(archive_install, "write", lambda p, rows: p.write_text(json.dumps(rows)))
    change = archive_install.Change(tmp_path, {"version": "2.0", "edition": "test"}, tmp_path)

    def perform(progress):
        progress(45, "Остановка")
        raise PermissionError(5, "SECRET")

    with pytest.raises(PermissionError):
        change.maintain("Удаление", perform, lambda *args: None)
    rows = json.loads((tmp_path / "archive-setup.json").read_bytes())
    assert rows[-1]["code"] == 5 and rows[-1]["step"] == "Остановка" and "SECRET" not in str(rows)
    (tmp_path / "archive-host.log").write_text("ok")
    (tmp_path / "config.json").write_text("SECRET")
    (tmp_path / "saved").mkdir()
    (tmp_path / "saved/archive-host.log").write_text("SECRET")
    with zipfile.ZipFile(io.BytesIO(), "w") as archive:
        bundle._add_archive_logs(archive, None, None)
        assert set(archive.namelist()) == {"archive-logs/archive-setup.json", "archive-logs/archive-host.log"}
    change.maintain("Удаление", lambda report: report(100, "Готово"), lambda *args: None, keep_log=False)
    assert not (tmp_path / "archive-setup.json").exists()


@pytest.fixture
def app():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize("online", [True, False])
def test_logs_button(app, monkeypatch, tmp_path, online):
    import datadirs
    from ui.pages import SettingsPage
    monkeypatch.setattr(support, "SENDING_AVAILABLE", online)
    monkeypatch.setattr(datadirs, "LOGS", tmp_path / "logs")
    seen = []
    monkeypatch.setattr(os, "startfile", seen.append, raising=False)
    page = SettingsPage()
    page.set_debug(True)
    page.btn_open_logs.click()
    assert seen == [str(datadirs.LOGS)] and datadirs.LOGS.is_dir()
    assert hasattr(page, "btn_collect") != online
    page.deleteLater()
