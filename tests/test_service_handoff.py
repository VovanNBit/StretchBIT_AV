"""Переход local→remote: mock backend и собственные потоки, без SYSTEM/ETW/VPN."""
import threading
from types import SimpleNamespace as NS

import pytest

from service import handoff, remote
from ui.service_link import ServiceLink


def test_drain_does_not_trust_stop_that_forgets_live_thread():
    release = threading.Event()
    started = threading.Event()
    def run():
        started.set()
        release.wait()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert started.wait(2)
    class Local:
        _threads = [thread]
        def stop(self):
            self._threads = []
    drain = handoff.Drain([Local()])
    try:
        assert not drain.run(wait=0)
        assert thread in drain.threads
    finally:
        release.set()
        thread.join(2)
    assert drain.run(wait=0)


def test_drain_retries_failed_stop_and_keeps_references():
    calls = []
    class Local:
        def stop(self):
            calls.append(True)
            if len(calls) == 1:
                raise OSError("fixture")
    local = Local()
    drain = handoff.Drain([local])
    assert not drain.run(wait=0) and drain.objects == [local]
    assert drain.run(wait=0) and len(calls) == 2


def test_vpn_and_blocked_network_defer_before_any_stop():
    for state, blocked in (("connected", False), ("connecting", False), ("disconnecting", False),
                           ("disconnected", True)):
        window = NS(tool_windows={"vpn": NS(backend=NS(state=state, blocked=blocked))})
        assert "VPN" in handoff.busy_reason(window)


def test_busy_scan_defers_before_any_stop():
    window = NS(tool_windows={}, _full_cancel=threading.Event())
    assert handoff.busy_reason(window)


def test_failed_drain_never_installs_global_adapters(monkeypatch):
    calls = []
    monkeypatch.setattr(remote, "install", lambda client: calls.append(client))
    link = NS(pending=True, window=NS(_quitting=False, statusBar=lambda: NS(showMessage=lambda *a: None)),
              drain=object(), client=object())
    ServiceLink._on_drain(link, {"ready": False})
    assert calls == [] and link.drain is not None and not link.pending


def test_successful_commit_adopts_state_without_touching_vpn(monkeypatch):
    calls = []
    import launcher
    monkeypatch.setattr(remote, "install", lambda client: calls.append("install"))
    monkeypatch.setattr(launcher, "configure", lambda client: calls.append("launcher"))
    window = NS(
        _quitting=False, monitor=object(), net_monitor=object(), _service_handoff=True,
        attach_service=lambda client: calls.append("attach"),
        _apply_service_status=lambda status, **kw: calls.append(("status", kw)),
        _show_service_guards=lambda guards: calls.append("guards"),
        toggle_network=lambda: calls.append("network"),
        tool_windows={"vpn": NS(adopt_service_status=lambda status: calls.append(("vpn_snapshot", status)))},
        refresh_quarantine=lambda: None, recovery_journal_changed=lambda: None,
        statusBar=lambda: NS(showMessage=lambda *a: None),
    )
    client = object()
    link = NS(window=window, client=client, pending=True, snapshot={"network": True},
              _enable=lambda: calls.append("enable"), timer=NS(stop=lambda: None), drain=object())
    ServiceLink._on_drain(link, {"ready": True, "status": {}, "guards": {}, "vpn": {"state": "disconnected"}})
    assert calls[:3] == ["install", "launcher", "attach"]
    assert ("status", {"adopt_folders": True, "configure_guards": False}) in calls
    assert ("vpn_snapshot", {"state": "disconnected"}) in calls
    assert not window._service_handoff and link.client is None and link.drain is None


def test_remote_vpn_snapshot_never_connects_or_disconnects():
    calls = []
    fake = remote.Remote(NS(call=lambda *a, **kw: pytest.fail("Не должно быть RPC")))
    backend = remote.RemoteBackend(fake, "vless", calls.append, "tun")
    backend.adopt_status({"state": "connected", "since": 4})
    backend.adopt_status({"state": "disconnected"})
    assert backend.state == "disconnected" and not calls
    assert fake._listeners["vpn"] == [backend._on_event]


def test_remote_resume_only_restores_requested_sensors():
    calls = []
    fake = remote.Remote(NS())
    client = NS(call=lambda *a, **kw: calls.append((a, kw)))
    fake.resume_sensors(client)
    assert not calls
    fake.listen("dns", lambda event: None)
    fake.resume_sensors(client)
    assert calls == [(("net.sensors",), {"on": True})]


def test_quick_backend_reboot_triggers_resync_even_without_link_down():
    from service.client import EventPump
    values = iter([{"boot": "first", "seq": 1, "events": []},
                   {"boot": "second", "seq": 1, "events": []}])
    links = []
    pump = None
    def call(*args, **kwargs):
        value = next(values)
        if value["boot"] == "second":
            pump._stop.set()
        return value
    pump = EventPump(NS(call=call), lambda event: None, links.append)
    pump._run()
    assert links == [True, True] and pump.boot == "second"


def test_shutdown_continues_after_unavailable_service_or_vpn(monkeypatch):
    import gui
    calls = []
    monkeypatch.setattr(gui.verdict_cache, "flush", lambda: None)
    monkeypatch.setattr(gui.scan_pool, "shutdown", lambda: None)
    monkeypatch.setattr(gui, "_dlog", NS(exception=lambda *args: calls.append("logged")))
    def failed():
        raise OSError("служба уже завершена")
    window = NS(_full_cancel=None, recovery_window=None, scan_page=NS(shutdown=failed),
                autoruns_window=None, proc_window=None, net_monitor=None, monitor=None,
                _service_pump=NS(stop=lambda: calls.append("pump")), decoy_watcher=NS(stop=lambda: None),
                launch_guard=None, stealer_guard=None, amsi_server=None, pslog_watch=None, memwatch=None,
                tool_windows={"vpn": NS(shutdown=failed)})
    gui.MainWindow._shutdown_all(window)
    assert calls == ["logged", "pump", "logged"]
