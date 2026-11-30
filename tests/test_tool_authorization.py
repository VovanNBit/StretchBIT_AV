"""Одноразовое подтверждение и безопасные файловые/реестровые адаптеры (только mock/temp)."""
import copy
import hashlib
import stat
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from service import toolbroker, toolclient, toolextensions, toolops, toolstartup
from service.pipeserver import Client
from service.toolpermissions import NeedAdmin

OWNER = ("S-1-5-21-111-222-333-1001", 2, 100)


def caller(admin=False, **values):
    return Client(**({"pid": OWNER[2], "image": "app", "sid": OWNER[0], "session": OWNER[1],
                     "elevated": admin} | values))


def job(action, ref=None, admin=False):
    return toolbroker.Job(OWNER, action, request={"ref": ref} if ref else {}, admin=admin)


@pytest.fixture
def approvals(monkeypatch):
    waiting, executed = [], []
    class Thread:
        def __init__(self, target, args, **kwargs):
            self.run = lambda: target(*args)
        def start(self):
            waiting.append(self.run)
    monkeypatch.setattr(toolbroker.threading, "Thread", Thread)
    broker = toolbroker.ToolBroker()
    monkeypatch.setattr(broker.operations, "run",
                        lambda job: executed.append((job.owner, job.admin, job.request)) or "ok")
    ref = broker.operations.catalog.issue(OWNER, "driver", {"service": "Vendor", "command": "SECRET"})
    request = {"action": "drivers.disable", "ref": ref}
    return broker, waiting, executed, request


def test_approval_is_native_admin_only_single_use_and_bound_to_original_owner(approvals):
    broker, waiting, executed, request = approvals
    manager = broker.approvals
    ticket = manager.propose(caller(), request, True)["ticket"]
    assert manager.propose(caller(), dict(request), True)["ticket"] == ticket
    admin = caller(True, pid=200, sid="S-1-5-21-1-2-3-500")
    with pytest.raises(PermissionError):
        manager.info(caller(), ticket)
    with pytest.raises(PermissionError):
        manager.approve(caller(), ticket, True)
    assert "SECRET" not in str(manager.info(admin, ticket))
    assert not executed
    with pytest.raises(PermissionError):
        manager.approve(admin, ticket, False)
    assert manager.approve(admin, ticket, True)
    with pytest.raises(PermissionError):
        manager.approve(admin, ticket, True)
    with pytest.raises(PermissionError):
        manager.result(caller(pid=101), ticket)
    result = manager.result(caller(), ticket)
    assert result["state"] == "approved" and len(result["job"]) == 64
    assert manager.abandon(caller(), ticket) is False
    waiting.pop()()
    assert executed == [(OWNER, True, request)]


def test_approval_does_not_accept_paths_and_can_be_cancelled(approvals):
    broker, _, _, request = approvals
    with pytest.raises(ValueError):
        broker.approvals.propose(caller(), request | {"exe": "cmd.exe"}, True)
    with pytest.raises(PermissionError):
        broker.approvals.propose(caller(), request, False)
    ticket = broker.approvals.propose(caller(), request, True)["ticket"]
    with pytest.raises(OSError):
        broker.approvals.propose(caller(), request | {"action": "checks.fix"}, True)
    assert broker.approvals.abandon(caller(), ticket)
    with pytest.raises(PermissionError):
        broker.approvals.approve(caller(True), ticket, True)
    ticket = broker.approvals.propose(caller(), request, True)["ticket"]
    broker.approvals.items[ticket].expires = 0
    with pytest.raises(PermissionError):
        broker.approvals.info(caller(True), ticket)


def test_job_preserves_need_admin_type_without_elevating_gui(monkeypatch):
    def denied(*args):
        raise NeedAdmin("one operation")
    broker = toolbroker.ToolBroker(denied)
    value = job("restore.list")
    broker._execute(value, "")
    assert value.done and value.error_kind == "NeedAdmin" and value.result is None
    monkeypatch.setattr(toolbroker, "MAX_RESULT", 4)
    broker.runner = lambda *args: "too large"
    value = job("restore.list")
    broker._execute(value, "")
    assert value.result is None and "большой" in value.error


def test_client_elevates_only_protected_confirmation_helper(monkeypatch):
    from service import elevate, winapi
    import sys
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    calls = []
    token = "a" * 64
    def call(op, **args):
        calls.append((op, args))
        if op == "tool.propose":
            return {"ticket": token}
        if op == "tool.approval_result":
            return {"state": "approved", "job": "b" * 64}
        return True
    monkeypatch.setattr(elevate, "start", lambda args: calls.append(("uac", args)) or 123)
    monkeypatch.setattr(elevate, "exit_code", lambda handle: 0)
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(WaitForSingleObject=lambda *args: 0))
    request = {"action": "drivers.disable", "ref": token}
    assert toolclient._request_admin(SimpleNamespace(call=call), request) == "b" * 64
    assert ("uac", ["--broker-approve", token]) in calls
    assert calls[-1] == ("tool.approval_abandon", {"ticket": token})


def test_source_cannot_be_automatically_elevated_for_confirmation(monkeypatch):
    import sys
    from service import elevate
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(elevate, "start", lambda *args: pytest.fail("Source elevation"))
    with pytest.raises(PermissionError):
        toolclient._request_admin(None, {})


@pytest.fixture
def startup(tmp_path, monkeypatch):
    from recovery import journal
    import programfiles
    import privatefiles
    folder = tmp_path / "common"
    folder.mkdir()
    source = folder / "sample.lnk"
    source.write_bytes(b"original shortcut")
    backup = tmp_path / "private" / "backup"
    saved = []
    monkeypatch.setattr(toolstartup, "root", lambda: folder)
    monkeypatch.setattr(toolops, "_trusted_parent", lambda path: None)
    monkeypatch.setattr(toolops, "_trusted_file", lambda path: None)
    monkeypatch.setattr(journal, "BACKUP_DIR", backup)
    monkeypatch.setattr(journal, "log_action", lambda *args: saved.append(copy.deepcopy(args)))
    monkeypatch.setattr(privatefiles, "protect_directory", lambda path, **kw: path.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(programfiles, "mkdir", lambda path: path.mkdir())
    monkeypatch.setattr(programfiles, "publish_acl", lambda path: None)
    @contextmanager
    def output(path):
        with path.open("xb") as stream:
            yield stream
    monkeypatch.setattr(programfiles, "output", output)
    return source, saved


def test_common_startup_uses_verified_copy_and_never_overwrites_unknown_files(startup):
    source, saved = startup
    stamp = hashlib.sha256(source.read_bytes()).hexdigest()
    item = SimpleNamespace(value={"kind": "startup", "name": source.name, "location": "common",
                                   "extra": {"file": str(source)}}, stamp=stamp)
    toolstartup.disable(job("autoruns.disable"), item)
    assert not source.exists()
    data = saved[0][2]
    assert saved[0][1] == "tool.startup" and data["tool_owner"] == OWNER[0]
    source.write_bytes(b"foreign file")
    with pytest.raises(FileExistsError):
        toolstartup.undo(data)
    assert source.read_bytes() == b"foreign file"
    source.unlink()  # Только созданный самим тестом посторонний файл временного каталога.
    backup = Path(data["backup"])
    backup.write_bytes(b"changed backup")
    with pytest.raises(ValueError):
        toolstartup.undo(data)
    assert not source.exists()
    backup.write_bytes(b"original shortcut")
    toolstartup.undo(data)
    assert source.read_bytes() == b"original shortcut"


def test_common_startup_does_not_accept_other_folder(startup):
    source, saved = startup
    other = source.parent.parent / "outside.lnk"
    other.write_bytes(b"keep")
    item = SimpleNamespace(value={"extra": {"file": str(other)}}, stamp="a" * 64)
    with pytest.raises(PermissionError):
        toolstartup.disable(job("autoruns.disable"), item)
    assert other.read_bytes() == b"keep" and not saved


def test_privileged_file_guard_checks_ancestors_before_touching_user_path(monkeypatch):
    import winacl
    path = Path(r"C:\untrusted\hidden\image.exe")
    calls = []
    monkeypatch.setattr(toolops, "local_file", lambda path: True)
    monkeypatch.setattr(Path, "lstat", lambda path: calls.append(path) or
                        SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0))
    monkeypatch.setattr(winacl, "_problem",
                        lambda path, *args: "untrusted" if path.name == "untrusted" else "")
    with pytest.raises(PermissionError):
        toolops._trusted_file(path)
    assert path not in calls and path.parent not in calls


def test_registry_guard_allows_creator_owner_of_trusted_parent_but_not_real_user_write(monkeypatch):
    import winacl
    monkeypatch.setattr(winacl, "_registry_link", lambda path: False)
    monkeypatch.setattr(winacl, "access", lambda *args, **kw:
                        ("S-1-5-18", [("S-1-3-0", 0xF003F)]))
    assert winacl.registry_admin_only(r"Software\Vendor\Tool")[0]
    monkeypatch.setattr(winacl, "access", lambda *args, **kw:
                        ("S-1-5-18", [(OWNER[0], 2)]))
    assert not winacl.registry_admin_only(r"Software\Vendor\Tool")[0]


@pytest.fixture
def extension(monkeypatch):
    import winreg
    from recovery import journal
    state = {"children": 0, "values": {"1": {"value": "id;SECRET_URL", "kind": winreg.REG_SZ}}}
    item = {"key": r"Software\Policies\Vendor\ExtensionInstallForcelist", "value_name": "1",
            "browser": "Browser", "ext_id": "a" * 32, "name": "a" * 32}
    saved = []
    monkeypatch.setattr(toolextensions, "collect", lambda: [dict(item)])
    monkeypatch.setattr(toolextensions, "snapshot", lambda key: copy.deepcopy(state))
    monkeypatch.setattr(toolextensions, "missing_or_snapshot", lambda key: copy.deepcopy(state))
    monkeypatch.setattr(toolops, "_machine_key", lambda key: None)
    @contextmanager
    def key(*args, **kwargs):
        yield 123
    monkeypatch.setattr(winreg, "OpenKey", key)
    monkeypatch.setattr(winreg, "CreateKeyEx", key)
    monkeypatch.setattr(winreg, "DeleteValue", lambda key, name: state["values"].pop(name))
    monkeypatch.setattr(winreg, "SetValueEx", lambda key, name, reserved, kind, value:
                        state["values"].update({name: {"value": value, "kind": kind}}))
    monkeypatch.setattr(journal, "log_action", lambda *args: saved.append(copy.deepcopy(args)))
    return toolops.Operations(), state, saved


def test_machine_browser_policy_needs_no_uac_and_has_cas_undo(extension):
    operations, state, saved = extension
    row = operations.run(job("extensions.list"))[0]
    assert "SECRET" not in str(row)
    operations.run(job("extensions.remove", row["ref"]))
    assert state["values"] == {}
    data = saved[0][2]
    state["values"]["foreign"] = {"value": "keep", "kind": 1}
    with pytest.raises(ValueError):
        toolextensions.undo(data)
    assert state["values"]["foreign"]["value"] == "keep"
    state["values"].clear()
    toolextensions.undo(data)
    assert state["values"]["1"]["value"] == "id;SECRET_URL"


def test_browser_personal_files_are_not_sent_to_privileged_backend(monkeypatch):
    from toolbox import extensions
    calls = []
    key = ("HKLM", r"Software\Policies\Vendor\ExtensionInstallForcelist", "1")
    item = extensions.Extension("Browser", "profile", "id", registry=[key])
    item.broker_registry_refs = {key: "a" * 64}
    monkeypatch.setattr(toolclient, "available", lambda *args: True)
    monkeypatch.setattr(toolclient, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    monkeypatch.setattr(extensions, "_delete_registry", lambda *args: pytest.fail("User-written HKLM restore"))
    monkeypatch.setattr(extensions.journal, "log_action", lambda *args: pytest.fail("Unsafe local machine undo"))
    extensions.remove_extension(item)
    assert calls == [(("extensions.remove",), {"ref": "a" * 64})]


def test_memory_dialog_open_and_refresh_do_not_create_unbounded_instances(monkeypatch):
    monkeypatch.setattr("ui.access.allowed", lambda scope: True)
    from processmanager import memview
    created, shown = [], []
    class Window:
        def __init__(self, *args, **kwargs):
            created.append(args)
            self.destroyed = SimpleNamespace(connect=lambda fn: None)
        def show(self):
            shown.append(True)
        def raise_(self):
            pass
        def activateWindow(self):
            pass
    monkeypatch.setattr(memview, "_memory_windows", {})
    monkeypatch.setattr(memview, "MemoryDialog", Window)
    monkeypatch.setattr(memview, "keep_window", lambda window: None)
    one = memview.show_memory(200, "program", 10.0)
    assert memview.show_memory(200, "program", 10.0) is one
    assert len(created) == 1 and len(shown) == 2
