"""Синтетические события. Не запускаем реальный ETW и не приостанавливаем процессы."""
import ctypes
import logging
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from dev_tools import dev_gui
from processmanager import etw
from service import client, guards, toolprocesses, winapi
from toolbox import stealerguard as sg


def _data(name):
    return bytes(32) + ("\\Device\\HarddiskVolume2\\test\\" + name + "\0").encode("utf-16-le")


def test_native_filter_allows_only_create_and_falls_back():
    calls = []

    def enable(*args):
        if args[-1] is None:
            calls.append(None)
            return 0
        params = ctypes.cast(args[-1], ctypes.POINTER(etw._EnableParameters)).contents
        assert params.Version == 2 and params.FilterDescCount == 1
        desc = params.EnableFilterDesc.contents
        assert desc.Type == 0x80000200
        calls.append(ctypes.string_at(desc.Ptr, desc.Size))
        return 87

    assert etw._enable_file_events(enable, (), {sg.EVENT_CREATE}) == 0
    assert calls == [bytes([1, 0, 1, 0, 12, 0]), None]


def test_etw_filters_before_copy_and_keeps_timestamp():
    from networkmonitor.dns_etw import EVENT_RECORD
    callback = Mock()
    trace = etw.EtwTrace("test", etw.KERNEL_FILE, 0, callback, {12}, file_events=True)
    data = ctypes.create_string_buffer(b"event")
    record = EVENT_RECORD(UserData=ctypes.addressof(data), UserDataLength=5)
    record.EventHeader.TimeStamp = 123
    record.EventHeader.ProcessId = 57
    trace._on_event(ctypes.pointer(record))
    callback.assert_not_called()
    record.EventHeader.EventDescriptor.Id = 12
    trace._on_event(ctypes.pointer(record))
    callback.assert_called_once_with(12, 57, b"event", 123)


def test_loss_reports_only_changed_counters(caplog):
    trace = etw.EtwTrace("test", etw.KERNEL_FILE, 0, Mock(), {12}, file_events=True)
    with caplog.at_level(logging.WARNING, logger="sbit.etw"):
        for lost in (0, 3, 3, 5):
            trace._record_losses(SimpleNamespace(EventsLost=lost, RealTimeBuffersLost=int(lost > 0)))
    assert trace.losses == (5, 1)
    assert sum("потеряно событий" in line for line in caplog.messages) == 2


def test_pending_work_drains_on_shutdown_and_worker_survives_error(monkeypatch, caplog):
    started, release = threading.Event(), threading.Event()
    calls = []

    def check(pid, path, kind, *, timestamp):
        started.set()
        assert release.wait(3)
        calls.append((pid, timestamp, threading.get_ident()))
        if pid == 10:
            raise OSError("test")

    def stopping():
        guard._on_etw(12, 12, _data("Cookies"), 33)
        trace.finished.return_value = True

    trace = Mock(start=Mock(return_value=0), stop=Mock(side_effect=stopping), finished=Mock(return_value=False))
    monkeypatch.setattr(etw, "EtwTrace", lambda *args, **kwargs: trace)
    monkeypatch.setattr(etw, "kernel_path", lambda name: name)
    monkeypatch.setattr(sg, "PENDING_LIMIT", 1)
    guard = sg.StealerGuard(Mock())
    monkeypatch.setattr(guard, "check_access", check)
    guard.start()
    try:
        guard._on_etw(12, 10, _data("Cookies"), 31)
        assert started.wait(2)
        guard._on_etw(12, 11, _data("Login Data"), 32)
        guard._on_etw(12, 42, _data("normal.txt"), 34)
        assert not calls and guard._pending.full()
    finally:
        release.set()
        guard.stop()
    assert [row[:2] for row in calls] == [(10, 31), (11, 32), (12, 33)]
    assert all(row[2] != threading.get_ident() for row in calls)
    assert guard._worker is None and not guard.running
    assert "Ошибка проверки" in caplog.text
    guard.stop()
    trace.stop.assert_called_once()


def test_saturation_never_silently_discards_an_accepted_event(monkeypatch, caplog):
    monkeypatch.setattr(sg, "PENDING_LIMIT", 1)
    guard = sg.StealerGuard(Mock())
    guard._on_etw(12, 42, _data("Login Data"), 10)
    pending = guard._pending
    blocked = threading.Event()
    put = pending.put

    def signal_wait(*args, **kwargs):
        if kwargs.get("block", True):
            blocked.set()
        return put(*args, **kwargs)

    monkeypatch.setattr(pending, "put", signal_wait)
    for i in (11, 12):
        blocked.clear()
        sender = threading.Thread(target=guard._on_etw, args=(12, 42, _data("Cookies"), i), daemon=True)
        sender.start()
        assert blocked.wait(2)
        assert pending.get(timeout=1)[-1] == i - 1
        sender.join(timeout=2)
        assert not sender.is_alive()
    assert pending.get(timeout=1)[-1] == 12
    assert sum("Очередь проверок" in m for m in caplog.messages) == 1


def test_stop_before_background_start_does_not_restart(monkeypatch):
    make = Mock()
    monkeypatch.setattr(etw, "EtwTrace", make)
    guard = sg.StealerGuard(Mock())
    guard.stop()
    guard.start()
    make.assert_not_called()


def test_fallback_does_not_leak_worker(monkeypatch):
    trace = Mock(start=Mock(return_value=5), finished=Mock(return_value=False))
    monkeypatch.setattr(etw, "EtwTrace", lambda *args, **kwargs: trace)
    guard = sg.StealerGuard(Mock())
    monkeypatch.setattr(guard, "_poll", guard._stop.wait)
    guard.start()
    assert guard.mode == "rm" and guard._worker is None
    guard.stop()
    assert not guard.running


def test_delayed_event_never_targets_reused_pid(monkeypatch):
    guard = sg.StealerGuard(Mock())
    check, close = Mock(), Mock()
    monkeypatch.setattr(guard, "_check_access", check)
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(OpenProcess=lambda *_: 23))
    monkeypatch.setattr(winapi, "close", close)
    monkeypatch.setattr(toolprocesses, "creation", lambda handle: 800)
    guard.check_access(900, "file", "kind", timestamp=799)
    check.assert_not_called()
    guard.check_access(900, "file", "kind", timestamp=810)
    check.assert_called_once_with(900, "file", "kind", 800)
    assert close.call_count == 2


def test_full_shutdown_waits_for_independent_guards_in_parallel():
    host = guards.GuardHost(Mock())
    both = threading.Barrier(2)
    completed = set()

    def stop(name):
        both.wait(3)
        completed.add(name)

    host.running.update({k: Mock(stop=lambda name=k: stop(name)) for k in ("launch", "stealer")})
    host.running["dns"] = Mock()
    host.apply(False, {})
    assert completed == {"launch", "stealer"}
    assert list(host.running) == ["dns"]


def test_remote_stop_allows_for_pending_file_checks():
    connection = Mock()
    client.RemoteMonitor(connection).stop()
    connection.call.assert_called_once_with("protection.set", on=False, timeout=45.0)


@pytest.mark.parametrize("result", [0, dev_gui.WAIT_TIMEOUT, 0xffffffff])
def test_local_shutdown_reports_actual_wait_result(monkeypatch, result):
    connection = Mock()
    monkeypatch.setattr(dev_gui, "_connection", lambda *args: connection)
    kernel = Mock(WaitForSingleObject=Mock(return_value=result))
    if result == 0:
        dev_gui._stop_core("", 42, 17, kernel)
    else:
        reason = "45 секунд" if result == dev_gui.WAIT_TIMEOUT else "проверить завершение"
        with pytest.raises(dev_gui.CoreShutdownError, match=reason):
            dev_gui._stop_core("", 42, 17, kernel)
    connection.call.assert_called_once_with("dev.stop", timeout=3)
    connection.close.assert_called_once()
    kernel.WaitForSingleObject.assert_called_once_with(17, 45000)
