"""Новые операции инструментов: подставная ОС, без реальных изменений и чтения памяти."""
import copy
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from service import toolautoruns, toolbroker, toolops, toolprocesses, toolviews
from service.toolcatalog import Catalog

OWNER = ("S-1-5-21-111-222-333-1001", 2, 100)


def job(action, ref=None, *, owner=OWNER, admin=False, **request):
    if ref is not None:
        request["ref"] = ref
    return toolbroker.Job(owner, action, request=request, admin=admin)


def test_catalog_references_are_owned_typed_expiring_and_immutable(monkeypatch):
    catalog = Catalog()
    value = {"path": "backend path", "nested": [1]}
    ref = catalog.issue(OWNER, "driver", value, {"start": 3})
    value["nested"].append(2)
    selected = catalog.get(OWNER, "driver", ref)
    assert selected.value["nested"] == [1]
    selected.value["nested"].append(3)
    assert catalog.get(OWNER, "driver", ref).value["nested"] == [1]
    for identity, kind in ((("other", 2, 100), "driver"), (OWNER, "process")):
        with pytest.raises(PermissionError):
            catalog.get(identity, kind, ref)
    assert catalog.issue(OWNER, "driver", {"path": "backend path", "nested": [1]}, {"start": 3}) == ref
    catalog.items[ref].expires = time.monotonic() - 1
    with pytest.raises(PermissionError):
        catalog.get(OWNER, "driver", ref)
    monkeypatch.setattr("service.toolcatalog.PER_OWNER", 1)
    catalog.issue(OWNER, "driver", {})
    with pytest.raises(OSError):
        catalog.issue(OWNER, "driver", {"different": True})


@pytest.mark.parametrize("payload", [
    {"action": "drivers.disable", "service": "Tcpip"},
    {"action": "drivers.disable", "ref": "a" * 64, "path": "evil"},
    {"action": "checks.fix", "ref": "a" * 64, "fix": {"op": "reg_set"}},
    {"action": "checks.unlock", "ref": "a" * 64, "sid": OWNER[0]},
    {"action": "autoruns.disable", "ref": "a" * 64, "command": "cmd.exe"},
    {"action": "process.memory", "ref": "a" * 64, "address": 0},
    {"action": "process.scan", "ref": "a" * 64, "rules": "user.yar"},
    {"action": "process.scan", "ref": "a" * 64, "full": 1},
    {"action": "process.terminate", "pid": 4},
])
def test_no_target_or_executable_can_be_supplied_by_gui(payload):
    with pytest.raises(ValueError):
        toolbroker.validate(payload)


@pytest.fixture
def drivers(monkeypatch):
    from scanner import drivers as native
    from recovery import journal
    state = {"Start": 3, "Type": 1, "ImagePath": "protected.sys"}
    saved = []
    monkeypatch.setattr(native, "list_drivers", lambda: [native.Driver("protected.sys", service="Vendor")])
    monkeypatch.setattr(native, "load_db", lambda: native.Database())
    monkeypatch.setattr(native, "check", lambda driver, db: driver)
    monkeypatch.setattr(toolops, "_service_state", lambda name: copy.deepcopy(state))
    monkeypatch.setattr(toolops, "_set_driver_start", lambda name, start: state.update(Start=start))
    monkeypatch.setattr(journal, "log_action", lambda *args: saved.append(copy.deepcopy(args)))
    return toolops.Operations(), state, saved


def test_driver_disable_and_undo_use_backend_state_not_client_data(drivers):
    operations, state, saved = drivers
    row = operations.run(job("drivers.list"))[0]
    row["item"]["service"] = "OtherService"
    operations.run(job("drivers.disable", row["ref"]))
    assert state["Start"] == 4
    assert saved[0][1] == "tool.driver"
    data = saved[0][2]
    assert data["service"] == "Vendor" and data["tool_owner"] == OWNER[0]
    toolops.undo_driver(data)
    assert state["Start"] == 3
    with pytest.raises(PermissionError):
        operations.run(job("drivers.disable", row["ref"]))  # Одноразовая ссылка.


def test_changed_driver_and_boot_driver_fail_closed(drivers):
    operations, state, saved = drivers
    ref = operations.run(job("drivers.list"))[0]["ref"]
    state["ImagePath"] = "changed.sys"
    with pytest.raises(ValueError):
        operations.run(job("drivers.disable", ref))
    assert not saved and state["Start"] == 3
    state["Start"] = 0
    ref = operations.run(job("drivers.list"))[0]["ref"]
    with pytest.raises(PermissionError, match="администратора"):
        operations.run(job("drivers.disable", ref))
    assert state["Start"] == 0
    ref = operations.run(job("drivers.list"))[0]["ref"]
    operations.run(job("drivers.disable", ref, admin=True))
    data = saved[0][2]
    assert data["tool_admin_undo"] is True
    state["ImagePath"] = "another.sys"
    with pytest.raises(ValueError):
        toolops.undo_driver(data)
    assert state["Start"] == 4


def test_explicit_registry_scope_never_replaces_global_hkcu(monkeypatch):
    from recovery import registry
    from service import winapi
    monkeypatch.setattr(winapi, "advapi", lambda: pytest.fail("Global HKCU override"))
    normal = registry.resolve("HKCU", "Software\\Test")
    with registry.user_scope(OWNER[0]):
        assert registry.resolve("HKCU", "Software\\Test") == (
            registry.winreg.HKEY_USERS, OWNER[0] + "\\Software\\Test")
        assert registry.current_sid() == OWNER[0]
        assert registry.hives_to_scan() == ["HKLM", "HKCU"]
    assert registry.resolve("HKCU", "Software\\Test") == normal


def test_recovery_uses_fresh_server_findings_captures_undo_and_checks_cas(monkeypatch):
    from recovery import actions, checks, journal
    finding = checks.Finding("proxy", "Policy", "Bad", "detail", "bad", "Fix",
                             {"op": "reg_delete", "hive": "HKLM", "path": "fixed", "name": "Value"})
    current, saved = ["before"], []
    monkeypatch.setattr(checks, "run_all", lambda: checks.CheckResults({"proxy": [finding]}))
    monkeypatch.setattr(checks, "CHECKS", {"proxy": lambda: [finding]})
    monkeypatch.setattr(toolops, "_state", lambda fix: current[0])
    original_log = journal.log_action

    def log(title, op, data):
        if journal._captured.get() is not None:
            return original_log(title, op, data)
        saved.append((title, op, copy.deepcopy(data)))
        return None

    monkeypatch.setattr(journal, "log_action", log)

    def change(value):
        assert value.fix["path"] == "fixed"
        current[0] = "after"
        journal.log_action("raw", "reg_restore", {"hive": "HKLM", "path": "fixed"})
        return "Fixed"
    monkeypatch.setattr(actions, "apply_fix", change)
    operations = toolops.Operations()
    row = operations.run(job("checks.scan"))["findings"]["proxy"][0]
    row["item"]["fix"]["path"] = "attacker path"
    assert operations.run(job("checks.fix", row["ref"])) == "Fixed"
    data = saved[0][2]
    assert saved[0][1] == "tool.recovery" and data["tool_admin_undo"] is True
    assert data["fix"]["path"] == "fixed" and data["records"][0]["op"] == "reg_restore"
    monkeypatch.setitem(journal.UNDO_HANDLERS, "reg_restore", lambda data: "Restored")
    current[0] = "foreign change"
    with pytest.raises(ValueError):
        toolops.undo_recovery(data)
    current[0] = "after"
    assert toolops.undo_recovery(data) == "Restored"


def test_changed_finding_is_not_applied(monkeypatch):
    from recovery import actions, checks
    finding = checks.Finding("hosts", "hosts", "Bad", "", "bad", "remove",
                             {"op": "hosts_remove", "raw": "known line"})
    monkeypatch.setattr(checks, "run_all", lambda: checks.CheckResults({"hosts": [finding]}))
    monkeypatch.setattr(toolops, "_state", lambda fix: "stable")
    monkeypatch.setattr(checks, "CHECKS", {"hosts": lambda: []})
    monkeypatch.setattr(actions, "apply_fix", lambda *args: pytest.fail("Stale change"))
    operations = toolops.Operations()
    ref = operations.run(job("checks.scan"))["findings"]["hosts"][0]["ref"]
    with pytest.raises(ValueError, match="изменилась"):
        operations.run(job("checks.fix", ref))


def test_own_hkcu_repair_stays_in_user_gui(monkeypatch):
    from recovery import actions
    calls = []
    monkeypatch.setattr(toolviews.toolclient, "available", lambda *args: True)
    monkeypatch.setattr(toolviews.toolclient, "run", lambda *a, **kw: pytest.fail("SYSTEM HKCU write"))
    monkeypatch.setattr(actions, "apply_fix", lambda finding: calls.append(finding) or "local")
    item = SimpleNamespace(fix={"hive": "HKCU"})
    assert toolviews.fix_finding(item) == "local" and calls == [item]


def test_journal_records_are_isolated_and_sensitive_undo_requires_native_admin(monkeypatch, tmp_path):
    from recovery import journal
    from service.core import ServiceCore, NeedAdmin
    from service.pipeserver import Client
    row = {"id": "saved", "op": "tool.recovery",
           "data": {"tool_owner": OWNER[0], "tool_admin_undo": True}}
    monkeypatch.setattr(journal, "read_all", lambda: [row])
    calls = []
    monkeypatch.setattr(journal, "undo", lambda key: calls.append(key) or "ok")
    core = ServiceCore(tmp_path, monitor_factory=lambda *a: None)
    client = Client(100, "", sid=OWNER[0], session=2)
    other = Client(101, "", sid=OWNER[0] + "2", session=2)
    assert core.handle(other, "journal.list", {}) == []
    assert core.handle(client, "journal.list", {}) == [row]
    with pytest.raises(PermissionError):
        core.handle(other, "journal.undo", {"id": "saved"})
    with pytest.raises(NeedAdmin):
        core.handle(client, "journal.undo", {"id": "saved"})
    assert not calls
    client.elevated = True
    assert core.handle(client, "journal.undo", {"id": "saved"}) == "ok"


def test_task_arguments_are_not_leaked_to_standard_client(monkeypatch):
    from autoruns.model import Entry
    task = Entry("task", "\\Vendor\\Task", "Tasks", "program.exe SECRET_TOKEN",
                 exe="program.exe", extra={"task": "\\Vendor\\Task"})
    monkeypatch.setattr(toolautoruns, "collect", lambda: ([copy.deepcopy(task)], []))
    monkeypatch.setattr(toolautoruns, "allowed", lambda item: None)
    monkeypatch.setattr(toolops, "_state", lambda fix: "stable")
    operations = toolops.Operations()
    row = operations.run(job("autoruns.list"))["items"][0]
    assert "SECRET_TOKEN" not in row["item"]["command"]
    row = operations.run(job("autoruns.list", admin=True))["items"][0]
    assert "SECRET_TOKEN" in row["item"]["command"]


@pytest.fixture
def process(monkeypatch):
    from processmanager import system
    from service import winapi
    import ownproc
    operations = toolops.Operations()
    item = system.ProcInfo(200, 100, "program.exe", "program.exe", "user", 0, 0, 10.0)
    monkeypatch.setattr(system, "take_snapshot", lambda: [copy.deepcopy(item)])
    monkeypatch.setattr(toolprocesses, "identity", lambda value: {"pid": value.pid, "created": value.created,
                        "name": value.name, "exe": value.exe, "birth": 10})

    @contextmanager
    def pinned(value):
        assert value["created"] == 10.0
        yield
    monkeypatch.setattr(toolprocesses, "pinned", pinned)
    monkeypatch.setattr(ownproc, "is_own_process", lambda *args: False)
    monkeypatch.setattr(system, "query_flags", lambda pid: (False, False, False))
    monkeypatch.setattr(system, "enable_debug_privilege", lambda: True)
    monkeypatch.setattr(winapi, "process_sid", lambda pid: OWNER[0])
    monkeypatch.setattr(winapi, "session_of", lambda pid: OWNER[1])
    ref = operations.run(job("process.list"))[0]["ref"]
    return operations, item, ref


@pytest.mark.parametrize("action", ["terminate", "suspend", "resume"])
@pytest.mark.parametrize("elevated", [True, None, False])
def test_process_control_needs_no_uac_across_owners_and_sessions(process, monkeypatch, action, elevated):
    from processmanager import system
    from service import winapi
    operations, item, ref = process
    calls = []
    monkeypatch.setattr(system, "run_action", lambda action, info: calls.append(action) or "ok")
    monkeypatch.setattr(winapi, "process_sid", lambda pid: "S-1-5-18")
    monkeypatch.setattr(winapi, "session_of", lambda pid: OWNER[1] + 1)
    monkeypatch.setattr(system, "query_flags", lambda pid: (elevated, False, False))
    assert operations.run(job("process." + action, ref)) == "ok"
    assert calls == [action]
    item.core = True
    with pytest.raises(PermissionError):
        operations.run(job("process." + action, ref))
    item.core = False
    monkeypatch.setattr(system, "query_flags", lambda pid: (elevated, False, True))
    with pytest.raises(PermissionError):
        operations.run(job("process." + action, ref))
    assert calls == [action]


def test_memory_analysis_returns_structure_and_fixed_yara_names_not_bytes(process, monkeypatch):
    from processmanager import memdeep, memscan
    operations, item, ref = process
    monkeypatch.setattr(memdeep, "inspect_process", lambda *a: memdeep.MemoryReport(200, "program.exe"))
    report = operations.run(job("process.memory", ref))
    assert report == asdict(memdeep.MemoryReport(200, "program.exe"))
    chosen = []
    monkeypatch.setattr(memscan, "get_rules", lambda kind: chosen.append(kind) or "backend rules")
    monkeypatch.setattr(memscan, "scan_process", lambda rules, pid, **kw: memscan.MemResult("match", ["KnownRule"]))
    monkeypatch.setattr(memscan, "by_signature", lambda result, exe: result)
    result = operations.run(job("process.scan", ref, full=True, community=True))
    assert chosen == ["memory_all"] and result["matches"] == ["KnownRule"]
    assert "bytes" not in result and "data" not in result


@pytest.mark.parametrize("name", ["lsass.exe", "lsaiso.exe", "winlogon.exe", "csrss.exe", "smss.exe"])
@pytest.mark.parametrize("action", ["process.scan", "process.memory"])
def test_sensitive_process_diagnostics_do_not_require_admin(process, monkeypatch, name, action):
    from processmanager import memdeep, memscan
    operations, _, _ = process
    ref = operations.catalog.issue(OWNER, "process", {
        "pid": 200, "created": 10.0, "birth": 10, "name": name,
        "exe": str(Path(r"C:\Windows\System32") / name)})
    monkeypatch.setattr(memscan, "get_rules", lambda *a: object())
    monkeypatch.setattr(memscan, "scan_process", lambda *a, **kw: memscan.MemResult("denied"))
    monkeypatch.setattr(memdeep, "inspect_process", lambda *a: memdeep.MemoryReport(200, name, error="PPL"))
    result = operations.run(job(action, ref))
    assert result.get("status") == "denied" if action == "process.scan" else result["error"] == "PPL"
    assert not {"bytes", "data"} & result.keys()


def test_pid_is_pinned_and_reuse_rejected(monkeypatch):
    from service import winapi
    closed = []
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(OpenProcess=lambda *a: 123))
    monkeypatch.setattr(winapi, "close", closed.append)
    monkeypatch.setattr(toolprocesses, "creation", lambda handle: 99)
    with pytest.raises(ValueError), toolprocesses.pinned({"pid": 200, "birth": 10}):
        pytest.fail("Reused PID")
    assert closed == [123]


def test_process_story_needs_no_uac_and_warns_about_pid_reuse(process, monkeypatch):
    from processmanager import story
    operations, _, ref = process
    calls = []
    monkeypatch.setattr(story, "render", lambda pid: calls.append(pid) or "historical data")
    text = operations.run(job("process.story", ref))
    assert calls == [200] and "historical data" in text and "прежнем процессе" in text


def test_legacy_story_requires_native_admin_before_reading_history(monkeypatch, tmp_path):
    from service.core import ServiceCore
    from service.pipeserver import Client
    from service import guards
    calls = []
    monkeypatch.setattr(guards, "story_of", lambda pid: calls.append(pid) or "history")
    core = ServiceCore(tmp_path, monitor_factory=lambda *args: None)
    client = Client(100, "", sid=OWNER[0], session=2)
    with pytest.raises(PermissionError):
        core.handle(client, "story.get", {"pid": 200})
    with pytest.raises(PermissionError):
        core.op_story_get(client, {"pid": 200})
    assert not calls
    client.elevated = True
    with pytest.raises(ValueError):
        core.handle(client, "story.get", {"pid": True})
    assert core.handle(client, "story.get", {"pid": 200}) == "history"


def test_new_operation_results_can_be_released_without_bypassing_running_limit(monkeypatch):
    from service.pipeserver import Client
    waiting = []

    class Thread:
        def __init__(self, target, args, **kwargs):
            self.run = lambda: target(*args)

        def start(self):
            waiting.append(self.run)
    monkeypatch.setattr(toolbroker.threading, "Thread", Thread)
    broker = toolbroker.ToolBroker(lambda *a: "ok")
    client = Client(100, "", sid=OWNER[0], session=2)
    key = broker.start(client, {"action": "restore.list"}, True)
    with pytest.raises(ValueError):
        broker.release(client, key)
    waiting.pop()()
    assert broker.release(client, key) and not broker.jobs
