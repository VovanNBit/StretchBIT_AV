"""Расписание, доставка событий и обновления без реальной службы, сети и установки."""
from collections import deque
from datetime import datetime
import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from analyzer import folderview
from diag import features
from mainwindow import databases, protection, scans
from processmanager import memscan
from recovery import activity
from scanner import pool, schedule
from service.client import EventPump
from service.core import EVENTS_PER_CALL, ServiceCore
from ui import settings as cfg
import appinfo
import updatecheck
import updater


@pytest.fixture
def settings(monkeypatch):
    values = dict(cfg.DEFAULTS)
    monkeypatch.setattr(cfg, "get", values.__getitem__)
    monkeypatch.setattr(cfg, "set_", values.__setitem__)
    monkeypatch.setattr(cfg, "store", Mock())
    monkeypatch.setattr(activity, "record", Mock())
    return values


def _at(hour, minute):
    return datetime(2026, 12, 17, hour, minute).timestamp()


@pytest.fixture
def window(settings):
    settings["schedule/enabled"] = True
    win = scans.ScansMixin()
    win.settings_page = Mock()
    win.protection_page = Mock()
    win.notifier = Mock()
    win._schedule_due = 0.0
    win._full_cancel = None
    win.add_event = Mock()
    win.toggle_full_scan = Mock(return_value=True)
    with patch.object(scans.time, "time", return_value=_at(11, 50)):
        win.check_schedule()
    assert win._schedule_due == _at(12, 0)
    return win


def test_first_postponement_survives_noon_and_overdue(window, settings):
    with patch.object(scans.time, "time", return_value=_at(11, 51)) as clock:
        window._schedule_postpone()
        postponed = settings["schedule/postponed"]
        assert postponed == _at(12, 51)
        for now in (_at(12, 1), _at(13, 30)):
            assert schedule.next_run(0, "1w", "12:00", now, postponed) == postponed
        clock.return_value = _at(12, 41)
        window.check_schedule()
        assert window._schedule_due == postponed
        clock.return_value = postponed
        window.check_schedule()
        window.check_schedule()
    window.toggle_full_scan.assert_called_once_with("full", all_drives=True)
    assert settings["schedule/last_run"] == postponed and settings["schedule/postponed"] == 0


def test_edit_invalidates_countdown_and_old_notification(window, settings):
    import gui
    old_callback = window.notifier.show.call_args.args[-1]
    settings["schedule/time"] = "18:00"
    settings["schedule/postponed"] = _at(12, 51)
    with patch.object(scans.time, "time", return_value=_at(11, 51)) as clock:
        gui.MainWindow.on_setting_changed(window, "schedule/time", "18:00")
        assert not window._schedule_due and not settings["schedule/postponed"]
        clock.return_value = _at(12, 0)
        window.check_schedule()
        clock.return_value = _at(17, 50)
        window.check_schedule()
        old_callback("now")
        assert not window.toggle_full_scan.called and window._schedule_due == _at(18, 0)


@pytest.mark.parametrize("reason", ["busy", "handoff", "refused"])
def test_scheduled_start_requires_acceptance(window, settings, reason):
    window._full_cancel = threading.Event() if reason == "busy" else None
    window._service_handoff = reason == "handoff"
    window.toggle_full_scan.return_value = False
    settings["schedule/postponed"] = _at(12, 0)
    window._schedule_now()
    assert window.toggle_full_scan.called == (reason == "refused")
    assert not window.add_event.called and not settings["schedule/last_run"]
    assert window._schedule_due == settings["schedule/postponed"] == _at(12, 0)
    if window._full_cancel:
        assert not window._full_cancel.is_set()


def _source(limit=2000):
    core = ServiceCore.__new__(ServiceCore)
    core._cond = threading.Condition()
    core._listeners = {}
    core._events = deque(maxlen=limit)
    core._evicted_through = core._seq = 0
    core.boot = "test"
    return core


def _pump(core, since):
    delivered, links, pages = [], [], []

    def call(op, **kwargs):
        response = core.op_events(SimpleNamespace(session=1), dict(kwargs, wait=0))
        pages.append(response)
        if not response["more"] or len(pages) > 5:
            pump._stop.set()
        return response

    pump = EventPump(SimpleNamespace(call=call), delivered.append, lambda _: links.append(len(delivered)))
    pump.seq, pump.boot = since, core.boot
    pump._run()
    return delivered, links, pages


def test_pages_preserve_first_event_and_replay_stays_bounded():
    core = _source()
    core.emit("db", "ok")
    for i in range(EVENTS_PER_CALL):
        core.emit("scanned", str(i))
    events, links, pages = _pump(core, 0)
    assert [event["seq"] for event in events] == list(range(1, EVENTS_PER_CALL + 2))
    assert events[0]["kind"] == "db" and not events[0]["replay"]
    assert [p["seq"] for p in pages] == [EVENTS_PER_CALL, EVENTS_PER_CALL + 1]
    assert not pages[0]["gap"] and links == [len(events)]
    replay, _, _ = _pump(core, -1)
    assert len(replay) == 100 and replay[0]["replay"] and replay[-1]["seq"] == core._seq


def test_buffer_loss_resyncs_even_on_live_connection_but_progress_coalescing_does_not():
    core = _source(2)
    core.emit("db_progress")
    core.emit("db_progress")
    first = core.op_events(SimpleNamespace(session=1), {"since": 0})
    assert not first["gap"] and first["seq"] == 2
    for _ in range(3):
        core.emit("scanned")
    lost = core.op_events(SimpleNamespace(session=1), {"since": 2})
    assert lost["gap"] and not core.op_events(SimpleNamespace(session=1), {"since": 3})["gap"]
    links = []
    responses = iter([first, lost])

    def call(*args, **kwargs):
        result = next(responses)
        if result is lost:
            pump._stop.set()
        return result

    pump = EventPump(SimpleNamespace(call=call), Mock(), links.append)
    pump.seq = 0
    pump._run()
    assert links == [True, True] and pump.seq == 5


def test_service_status_recovers_missed_update_once_when_monitor_off():
    win = protection.ProtectionMixin()
    win._service_db_last_update = 1.0
    win._service_db_progress = 0.2
    win.monitor = None
    win._reset_service_bases = Mock()
    win.refresh_dashboard = Mock()
    win.add_event = Mock()
    state = {"running": False, "db_last_update": 2.0, "db_partial": True}
    win._apply_service_status(state)
    assert win._service_db_progress is None and win._service_db_partial
    assert win.refresh_dashboard.called
    win._on_service_event({"kind": "db", "text": "ok", "data": {"last_update": 2.0, "partial": True}})
    win._reset_service_bases.assert_called_once()
    assert "частично" in win.add_event.call_args.args[0]


@pytest.mark.parametrize("outcome", ["partial", True, False])
def test_local_result_and_service_use_same_retry_interval(settings, monkeypatch, outcome):
    win = databases.DatabasesMixin()
    win.service = win.monitor = win.net_monitor = None
    win.update_progress, win.update_fraction, win.update_finished = Mock(), Mock(), Mock()
    win.refresh_dashboard, win.add_event, win.update_databases = Mock(), Mock(), Mock()
    win.statusBar = Mock()
    monkeypatch.setattr(databases, "QTimer", Mock())
    monkeypatch.setattr(updater, "update_all", Mock(return_value=outcome))
    monkeypatch.setattr(updater, "bases_missing", lambda: False)
    monkeypatch.setattr(updater, "drivers_need_refresh", lambda: False)
    monkeypatch.setattr(updater, "can_update", lambda: True)
    for module, name in [(features, "end_if_active"), (pool, "reset"),
                         (memscan, "reset_cache"), (folderview, "reset_bases")]:
        monkeypatch.setattr(module, name, Mock())
    win._update_job(True)
    assert win.update_finished.emit.call_args.args[1] == outcome
    now = 100 * 86400
    with patch.object(databases.time, "time", return_value=now) as clock:
        win._on_update_finished(*win.update_finished.emit.call_args.args)
        if not outcome:
            assert not settings["db/last_update"] and not win.add_event.called
            return
        partial = outcome == "partial"
        assert settings["db/partial"] == (now if partial else 0)
        assert ("частично" in win.add_event.call_args.args[0]) == partial
        source = SimpleNamespace(config={"db_last_update": now, "db_partial": now if partial else 0})
        for hours, due in [(3, False), (4, partial), (12, True)]:
            clock.return_value = now + hours * 3600
            win.update_databases.reset_mock()
            win.auto_update_check()
            assert win.update_databases.called == ServiceCore._update_due(source, clock.return_value) == due


@pytest.mark.parametrize("lower,higher", [
    ("1.3.0-alpha2", "1.3.0-beta1"), ("1.3.0-beta2", "1.3.0-beta10"),
    ("1.3.0-beta10", "1.3.0-rc.1"), ("1.3.0-rc2", "v1.3.0"),
    ("1.3.0-beta1", "1.3.0"), ("1.3.0", "1.3.1-beta1"),
])
def test_prerelease_order(lower, higher):
    assert updatecheck.newer(higher, lower) and not updatecheck.newer(lower, higher)
    assert not updatecheck.newer("1.3.0+build.999", "1.3")
    assert not updatecheck.newer("bad42", lower) and not updatecheck.newer(higher, "unknown")


@pytest.mark.parametrize("fail", ["download", "launch"])
def test_failed_update_leaves_no_pending_state(settings, monkeypatch, fail):
    win = databases.DatabasesMixin()
    win.isHidden = Mock(return_value=True)
    download = Mock(side_effect=OSError() if fail == "download" else None)
    launch = Mock(side_effect=OSError())
    monkeypatch.setattr(updatecheck, "download", download)
    monkeypatch.setattr(updatecheck, "run_installer", launch)
    with patch.object(threading.Thread, "start", lambda thread: thread.run()):
        win._download_and_install(SimpleNamespace(version="1.4.0"))
    assert launch.called == (fail == "launch")
    assert not settings["update/target"] and not settings["update/pending"]
    assert not databases.consume_pending_update()


@pytest.mark.parametrize("target,hidden,expected", [
    ("", "1", ""), ("1.4.0", "1", ""), ("1.3.0-beta1", "0", ""),
    ("v1.3.0", "1", "1"), ("1.3.0", "0", "0"),
])
def test_restart_requires_expected_version_and_consumes_marker_once(settings, monkeypatch,
                                                                   target, hidden, expected):
    monkeypatch.setattr(appinfo, "VERSION", "1.3.0")
    databases._set_pending_update(target, hidden)
    assert databases.consume_pending_update() == expected
    assert not databases.consume_pending_update()


def test_pending_is_set_between_download_and_launch(settings, monkeypatch):
    win = databases.DatabasesMixin()
    win.isHidden = Mock(return_value=False)
    states = []

    def observe(*_):
        states.append((settings["update/target"], settings["update/pending"]))

    monkeypatch.setattr(updatecheck, "download", observe)
    monkeypatch.setattr(updatecheck, "run_installer", observe)
    with patch.object(threading.Thread, "start", lambda thread: thread.run()):
        win._download_and_install(SimpleNamespace(version="1.4.0"))
    assert states == [("", ""), ("1.4.0", "0")]
    monkeypatch.setattr(appinfo, "VERSION", "1.3.0")
    assert not databases.consume_pending_update()  # мастер отменён
    assert settings["update/target"] == settings["update/pending"] == ""
