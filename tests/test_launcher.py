"""Брокер: пользовательские окна, фиксированные действия и изоляция фоновых заданий."""
import time
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import bootstrap
import launcher
from service import protocol, toolbroker, toolclient
from service.core import ServiceCore
from service.pipeserver import Client
from ui import settings as cfg

SID = "S-1-5-21-111-222-333-1001"
ROOT = Path(__file__).resolve().parent.parent


def caller(**kwargs):
    values = {"pid": 100, "image": "app.exe", "sid": SID, "session": 2}
    return Client(**(values | kwargs))


@pytest.fixture
def broker(monkeypatch):
    pending = []
    class Thread:
        def __init__(self, target, args, **kwargs):
            self.run = lambda: target(*args)
        def start(self):
            pending.append(self.run)
    monkeypatch.setattr(toolbroker.threading, "Thread", Thread)
    instance = toolbroker.ToolBroker(lambda job, description: description or "ok")
    return instance, pending


@pytest.mark.parametrize("permitted", [False, True])
def test_legacy_system_windows_always_denied(permitted):
    coordinator = launcher.Coordinator(lambda *args: pytest.fail("SYSTEM spawn"))
    with pytest.raises(PermissionError):
        coordinator.open(caller(), {"tool": "processes"}, permitted)


@pytest.mark.parametrize("sid", [SID, "S-1-5-18"])
def test_legacy_machine_role_cannot_create_windows_even_as_system(monkeypatch, sid):
    from service import winapi, elevate
    monkeypatch.setattr(winapi, "current_sid", lambda: sid)
    monkeypatch.setattr(elevate, "run_tool", lambda *args, **kwargs: pytest.fail("SYSTEM GUI"))
    assert bootstrap.dispatch(["app", "--machine-tool", "--owner-sid", SID,
                               "--tool", "processes"]) == 5
    with pytest.raises(PermissionError):
        winapi.launch_system_in_session(2, "app.exe", "--tool processes", SID)


def test_system_hkcu_override_and_user_environment_are_no_longer_available(monkeypatch):
    from service import winapi
    import os
    monkeypatch.setattr(winapi, "advapi", lambda: pytest.fail("HKCU override"))
    before = dict(os.environ)
    with pytest.raises(PermissionError), winapi.interactive_user_context(2, SID):
        pytest.fail("SYSTEM user context")
    assert dict(os.environ) == before


def test_old_system_run_tool_entry_is_denied_before_qt():
    from service import elevate
    assert elevate.run_tool(["app", "--tool", "processes"], system=True) == 5


def test_default_broker_policy_is_admin_controlled_and_persistent(tmp_path):
    core = ServiceCore(tmp_path, monitor_factory=lambda *args: None)
    status = core.handle(caller(), "launcher.status", {})
    assert status["allowed"] is True and status["broker"] == 1
    assert "drivers.disable" in status["operations"]
    with pytest.raises(PermissionError):
        core.handle(caller(), "launcher.policy", {"allowed": False})
    core.handle(caller(elevated=True), "launcher.policy", {"allowed": False})
    assert not ServiceCore(tmp_path, monitor_factory=lambda *args: None).config["launcher_allowed"]
    for payload in ({"allowed": "true"}, {"allowed": 1}):
        with pytest.raises(ValueError):
            core.handle(caller(elevated=True), "launcher.policy", payload)
    with pytest.raises(PermissionError):
        core.handle(caller(), "tool.start", {"action": "restore.list"})
    with pytest.raises(PermissionError):
        core.handle(caller(elevated=True), "launcher.open", {"tool": "processes"})
    assert protocol.OPS["launcher.policy"] == protocol.ADMIN


def test_gui_does_not_spawn_children_or_read_obsolete_personal_toggle(monkeypatch):
    monkeypatch.setattr(cfg, "get", lambda key: pytest.fail("Old launcher toggle"))
    monkeypatch.setattr(launcher, "CLIENT", SimpleNamespace(
        call=lambda *args, **kwargs: pytest.fail("Legacy launcher.open")))
    for name in ("processes", "autoruns", "drivers", "recovery"):
        for _ in range(5):
            assert not launcher.try_open(name)


def test_backend_availability_requires_new_protocol_and_not_personal_preferences(monkeypatch):
    monkeypatch.setattr(cfg, "get", lambda key: pytest.fail("Personal permission boundary"))
    for status, expected in (({"allowed": True, "broker": 1}, True),
                             ({"allowed": False, "broker": 1}, False),
                             ({"allowed": True}, False)):
        monkeypatch.setattr(launcher, "CLIENT", SimpleNamespace(call=lambda *a, value=status, **kw: value))
        assert toolclient.available() is expected


@pytest.mark.parametrize("payload", [
    {"action": "cmd.exe"}, {"action": "restore.list", "exe": "evil.exe"},
    {"action": "integrity.sfc_scan", "args": ["/Source:C:\\evil"]},
    {"action": "restore.enable", "sid": SID},
    {"action": "restore.enable", "pid": 4},
    {"action": "restore.enable", "session": 99},
    {"action": "restore.enable", "description": "unexpected"},
    {"action": ["restore.enable"]}, {"action": None},
    {"action": "restore.create", "description": "x" * 151},
    {"action": "restore.create", "description": "line\ncommand"},
    {"action": "restore.create", "description": 123},
    {"action": "registry.write", "path": "HKLM\\Software"},
    {"action": "process.memory", "pid": 500},
])
def test_untrusted_input_cannot_become_commands_paths_tokens_or_memory_access(broker, payload):
    instance, pending = broker
    with pytest.raises(ValueError):
        instance.start(caller(), payload, True)
    assert not pending and not instance.jobs


@pytest.mark.parametrize(("pid", "session", "sid"), [(0, 2, SID), (100, 0, SID),
                                                    (100, 2, ""), (100, 2, "../../other")])
def test_unknown_pipe_identity_is_denied(broker, pid, session, sid):
    with pytest.raises(PermissionError):
        broker[0].start(caller(pid=pid, session=session, sid=sid), {"action": "restore.list"}, True)


def test_one_active_system_operation_global_limit_and_owned_results(broker):
    instance, pending = broker
    args = instance.start(caller(), {"action": "restore.create", "description": "before update"}, True)
    assert len(args["job"]) == 64
    assert not instance.poll(caller(), args, True)["done"]
    for identity in (caller(), caller(sid=SID + "2"), caller(pid=101)):
        with pytest.raises(OSError, match="уже"):
            instance.start(identity, {"action": "restore.list"}, True)
    pending.pop()()
    state = instance.poll(caller(), args, True)
    assert state["done"] and state["result"] == "before update"
    for identity in (caller(sid=SID + "2"), caller(session=3), caller(pid=101)):
        with pytest.raises(PermissionError):
            instance.poll(identity, args, True)
        with pytest.raises(PermissionError):
            instance.cancel(identity, args, True)
    instance.start(caller(), {"action": "restore.list"}, True)
    assert len(pending) == 1


def test_job_capacity_expiry_and_shutdown(broker):
    instance, pending = broker
    for _ in range(toolbroker.MAX_JOBS):
        instance.start(caller(), {"action": "restore.list"}, True)
        pending.pop()()
    with pytest.raises(OSError):
        instance.start(caller(), {"action": "restore.list"}, True)
    for job in instance.jobs.values():
        job.finished = time.monotonic() - toolbroker.RETAIN_SECONDS - 1
    instance.start(caller(), {"action": "restore.list"}, True)
    assert len(instance.jobs) == 1
    pending.pop()()
    instance.stop()
    with pytest.raises(OSError, match="останавливается"):
        instance.start(caller(), {"action": "restore.list"}, True)


def test_cancel_uses_only_saved_job_handle_not_client_pid(broker):
    instance, _ = broker
    args = instance.start(caller(), {"action": "integrity.sfc_verify"}, True)
    terminated = []
    instance.jobs[args["job"]].process = SimpleNamespace(poll=lambda: None,
                                                        terminate=lambda: terminated.append(True))
    assert instance.cancel(caller(), args, True)
    assert terminated == [True]
    with pytest.raises(ValueError):
        instance.cancel(caller(), {"job": args["job"], "pid": 4}, True)
    # Отзыв политики не мешает владельцу дождаться/остановить начатую команду.
    assert instance.cancel(caller(), args, False)
    assert not instance.poll(caller(), args, False)["done"]
    with pytest.raises(PermissionError):
        instance.start(caller(), {"action": "restore.list"}, False)


def test_expired_and_malformed_job_ids_cannot_be_used(broker):
    instance, pending = broker
    args = instance.start(caller(), {"action": "restore.list"}, True)
    pending.pop()()
    instance.jobs[args["job"]].finished = time.monotonic() - toolbroker.RETAIN_SECONDS - 1
    with pytest.raises(PermissionError):
        instance.poll(caller(), args, True)
    assert not instance.jobs
    for key in (123, "", "../job", "a" * 65):
        with pytest.raises(ValueError):
            instance.poll(caller(), {"job": key}, True)


@pytest.mark.parametrize("key", list(toolbroker.INTEGRITY))
def test_integrity_commands_are_fixed_and_output_is_bounded(monkeypatch, key):
    from recovery import system
    import syscmd
    commands = []
    monkeypatch.setattr(syscmd, "system_exe", lambda name: "System32/" + name)
    def command(args, output, started):
        commands.append(args)
        output("x" * (toolbroker.MAX_OUTPUT + 100))
        started(SimpleNamespace(poll=lambda: 0))
        return 0
    monkeypatch.setattr(system, "run_command", command)
    job = toolbroker.Job((SID, 2, 100), "integrity." + key)
    assert toolbroker.ToolBroker._run(job, "") == 0
    expected = toolbroker.INTEGRITY[key]
    assert commands == [["System32/" + expected[0], *expected[1:]]]
    assert len(job.output) == toolbroker.MAX_OUTPUT and job.code == 0


def test_restore_description_is_data_and_error_is_reported(broker, monkeypatch):
    from recovery import system
    description = "'; harmless text; #"
    received = []
    monkeypatch.setattr(system, "create_restore_point", lambda text: received.append(text) or "ok")
    job = toolbroker.Job((SID, 2, 100), "restore.create")
    assert toolbroker.ToolBroker._run(job, description) == "ok"
    assert received == [description]
    instance, pending = broker
    instance.runner = lambda *args: (_ for _ in ()).throw(OSError("denied"))
    key = instance.start(caller(), {"action": "restore.list"}, True)
    pending.pop()()
    assert instance.poll(caller(), key, True)["error"] == "denied"


def test_installer_defaults_to_broker_without_launcher_checkbox():
    text = (ROOT / "installer.iss").read_text(encoding="utf-8")
    assert 'Name: "privilegedlauncher"' not in text
    line = next(line for line in text.splitlines() if 'Parameters: "--service-launcher-policy on"' in line)
    assert "Tasks:" not in line
    assert "--service-launcher-policy off" not in text
    assert "без выдачи токена SYSTEM" in text
    assert "startup/privileged_launcher" not in cfg.DEFAULTS


def test_launcher_widgets_are_hidden_and_do_not_write_settings(monkeypatch):
    from ui.pages import SettingsPage
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    page = SettingsPage()
    page.set_debug(True)
    assert page.chk_launcher.isHidden() and page.lbl_launcher_warning.isHidden()
    assert not hasattr(SettingsPage, "_on_launcher")
    page.close()
    assert app is QApplication.instance()


def test_remote_operation_uses_separate_channel_and_reports_output(monkeypatch):
    from service import client
    calls, output, closed = [], [], []
    states = iter([{"done": False, "output": "one", "result": None, "error": ""},
                   {"done": True, "output": "onetwo", "result": 0, "error": ""}])
    def call(op, **kwargs):
        calls.append((op, kwargs))
        if op == "tool.release":
            return True
        return {"job": "opaque"} if op == "tool.start" else next(states)
    connection = SimpleNamespace(call=call, close=lambda: closed.append(True))
    monkeypatch.setattr(launcher, "CLIENT", object())
    monkeypatch.setattr(client, "connect", lambda: connection)
    monkeypatch.setattr(toolclient.time, "sleep", lambda _: None)
    assert toolclient.run("integrity.sfc_verify", output=output.append) == 0
    assert output == ["one", "two"] and closed == [True]
    assert calls[0] == ("tool.start", {"action": "integrity.sfc_verify"})


def test_repeated_process_window_open_reuses_user_instance(monkeypatch):
    from mainwindow.tools import ToolsMixin
    from ui import access
    calls = []
    window = SimpleNamespace(show=lambda: calls.append("show"), raise_=lambda: None,
                             activateWindow=lambda: None)
    parent = SimpleNamespace(tool_blocked=lambda key: False, proc_window=window)
    monkeypatch.setattr(access, "allowed", lambda key: True)
    ToolsMixin.open_process_manager(parent)
    ToolsMixin.open_process_manager(parent)
    assert parent.proc_window is window and calls == ["show", "show"]


def test_recovery_reuses_original_window_and_applies_personal_locks(monkeypatch):
    from mainwindow.tools import ToolsMixin
    from ui import access
    calls = []
    window = SimpleNamespace(show=lambda: calls.append("show"), raise_=lambda: None,
                             activateWindow=lambda: None, show_tab=lambda tab: calls.append(tab),
                             set_allowed=lambda *args: calls.append(args))
    parent = SimpleNamespace(TAB_TOOLS=ToolsMixin.TAB_TOOLS,
                             tool_blocked=lambda key: False, recovery_window=window)
    parent._apply_recovery_access = lambda: ToolsMixin._apply_recovery_access(parent)
    monkeypatch.setattr(access, "allowed", lambda key: key == "btnSfcDism")
    ToolsMixin._apply_recovery_access(parent)
    ToolsMixin.open_recovery(parent, 1)
    ToolsMixin.open_recovery(parent, 1)
    assert calls == [(False, True, False), "show", (False, True, False), 1,
                     "show", (False, True, False), 1]
    assert parent.recovery_window is window


def test_repeated_autoruns_and_driver_open_reuses_original_windows():
    from mainwindow.tools import ToolsMixin
    calls = []
    def window():
        return SimpleNamespace(show=lambda: calls.append("show"), raise_=lambda: None,
                               activateWindow=lambda: None)
    autoruns, drivers = window(), window()
    parent = SimpleNamespace(tool_blocked=lambda key: False, autoruns_window=autoruns,
                             tool_windows={"drivers": drivers}, TOOL_BUTTONS={"drivers": "btnDrivers"})
    for _ in range(3):
        ToolsMixin.open_autoruns(parent)
        ToolsMixin.open_tool(parent, "drivers")
    assert parent.autoruns_window is autoruns and parent.tool_windows["drivers"] is drivers
    assert calls == ["show"] * 6


def test_on_top_setting_applies_to_all_user_tool_windows():
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QWidget
    from gui import MainWindow
    app = QApplication.instance() or QApplication([])
    main = QWidget()
    main.proc_window = QWidget()
    main.autoruns_window = QWidget()
    main.recovery_window = QWidget()
    main.tool_windows = {"drivers": QWidget()}
    windows = [main, main.proc_window, main.autoruns_window, main.recovery_window,
               main.tool_windows["drivers"]]
    for on in (True, False):
        MainWindow.apply_on_top(main, on)
        assert all(bool(window.windowFlags() & Qt.WindowType.WindowStaysOnTopHint) == on
                   for window in windows)
    for window in windows:
        window.close()
    assert app is QApplication.instance()


def test_repeated_integrity_click_during_start_does_not_create_more_threads(monkeypatch):
    from recovery.window import RecoveryWindow
    from PySide6.QtWidgets import QMessageBox
    calls = []
    monkeypatch.setattr(QMessageBox, "information", lambda *args: calls.append(True))
    page = SimpleNamespace(_proc=None, _command_pending=True)
    for _ in range(5):
        RecoveryWindow.start_command(page, "sfc_scan")
    assert calls == [True] * 5


@pytest.mark.skipif(sys.platform != "win32", reason="Windows system directory API")
def test_system_binary_directory_does_not_trust_user_systemroot(monkeypatch, tmp_path):
    import syscmd
    real = syscmd._system_directory()
    monkeypatch.setenv("SystemRoot", str(tmp_path / "untrusted"))
    assert syscmd._system_directory() == real


def test_restore_point_description_cannot_modify_powershell_script(monkeypatch):
    from recovery import system
    description = "'; harmless test; #"
    calls = []
    points = iter([[], [system.RestorePoint(1, description, "2026-11-26", "test")]])
    monkeypatch.setattr(system, "list_restore_points", lambda: next(points))
    def powershell(script, env, timeout):
        calls.append((script, env, timeout))
        return 0, "created", ""
    monkeypatch.setattr(system, "run_powershell", powershell)
    assert description in system.create_restore_point(description)
    script, env, timeout = calls[0]
    assert description not in script and "$env:AV_DESC" in script
    assert env == {"AV_DESC": description} and timeout == 180
