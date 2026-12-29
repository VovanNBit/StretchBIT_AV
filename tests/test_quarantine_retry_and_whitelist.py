"""Повторы после ошибки изоляции и прямое доверие без реальных защит/карантина."""
import hashlib
from types import SimpleNamespace

import pytest

import monitor


def make_monitor(tmp_path):
    return monitor.RealtimeMonitor([tmp_path], tmp_path, tmp_path, [], lambda *a: None,
                                   settle=0, system=[])


def test_failed_quarantine_waits_15_seconds_despite_file_events(tmp_path, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    mon = make_monitor(tmp_path)
    path = tmp_path / "fixture.bin"
    path.write_bytes(b"fixture")
    calls, events = [], []
    reason = SimpleNamespace(sha256="a" * 64)
    monkeypatch.setattr(monitor, "check_file", lambda *a: calls.append("check") or reason)
    monkeypatch.setattr(monitor, "auto_quarantine", lambda *a: True)
    monkeypatch.setattr(mon, "_watch_ransom", lambda *a: None)
    monkeypatch.setattr(monitor, "trusted_hashes", lambda: set())
    mon.on_event = lambda *a: events.append(a)
    def fail(*a, **kw):
        raise OSError("занят")
    monkeypatch.setattr("quarantine.quarantine_file", fail)
    mon._handle(path, 0)
    assert len(calls) == 1 and "15 с" in events[0][1]
    for second in (101, 110, 114.99):
        clock[0] = second
        mon._enqueue(path)
        assert mon._take_ready() == []
        mon._handle(path, 0)  # даже событие, уже взятое из очереди
    assert len(calls) == 1
    clock[0] = 115
    assert mon._take_ready() == [(path, 1)]
    mon._handle(path, 1)
    assert len(calls) == 2
    assert mon._take_ready() == []


def test_retry_reads_new_whitelist_before_any_isolation(tmp_path, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    mon = make_monitor(tmp_path)
    path = tmp_path / "fixture.bin"
    path.write_bytes(b"fixture")
    mon._quarantine_failed(path, 0)
    monkeypatch.setattr(monitor, "trusted_hashes", lambda: {"trusted"})
    def check(path, signatures, rules, trusted):
        assert trusted == {"trusted"}
        return None
    monkeypatch.setattr(monitor, "check_file", check)
    monkeypatch.setattr(mon, "_watch_ransom", lambda *a: None)
    monkeypatch.setattr("quarantine.quarantine_file",
                        lambda *a, **kw: pytest.fail("уже доверенный файл нельзя изолировать"))
    clock[0] = 115
    for path, tries in mon._take_ready():
        mon._handle(path, tries)
    assert path.exists()


def test_retry_limit_is_not_reset_by_events_during_pause(tmp_path, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    mon = make_monitor(tmp_path)
    path = tmp_path / "fixture.bin"
    mon._quarantine_failed(path, monitor.MAX_TRIES - 1)
    assert path not in mon._pending
    mon._enqueue(path)
    assert mon._take_ready() == []
    clock[0] = 115
    assert mon._take_ready() == [(path, monitor.MAX_TRIES)]


@pytest.fixture
def qapp():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize("confirm", [True, False])
def test_direct_whitelist_without_quarantine(qapp, tmp_path, monkeypatch, confirm):
    from PySide6.QtWidgets import QMessageBox, QPushButton
    from analyzer import fileops
    from recovery import threatlog
    from ui.protect_journal import ProtectJournalPage
    path = tmp_path / "fixture.bin"
    data = b"harmless fixture"
    path.write_bytes(data)
    monkeypatch.setattr(threatlog, "THREATS_FILE", tmp_path / "threats.json")
    monkeypatch.setattr("quarantine.list_quarantine", lambda **kw: [])
    key = threatlog.add(str(path), "threat", "test finding")
    trusted, actions = [], []
    monkeypatch.setattr("scanner.whitelist.add_to_whitelist",
                        lambda sha, name: trusted.append((sha, name)) or True)
    monkeypatch.setattr(fileops.journal, "log_action", lambda *a: actions.append(a))
    monkeypatch.setattr(fileops, "quarantine",
                        lambda *a: pytest.fail("прямое исключение без карантина"))
    monkeypatch.setattr(QMessageBox, "question", lambda *a: (
        QMessageBox.StandardButton.Yes if confirm else QMessageBox.StandardButton.No))
    page = ProtectJournalPage()
    assert "Разрешить" in [b.text() for b in page.findChildren(QPushButton)]
    assert "В белый список" not in [b.text() for b in page.findChildren(QPushButton)]
    page.tree.topLevelItem(0).setSelected(True)
    page.whitelist_selected()
    assert path.read_bytes() == data
    if confirm:
        assert trusted == [(hashlib.sha256(data).hexdigest(), str(path))]
        assert actions[0][1] == "whitelist_remove"
        assert threatlog.get(key)["status"] == threatlog.WHITELISTED
    else:
        assert trusted == [] and actions == []
        assert threatlog.get(key)["status"] == threatlog.FOUND
