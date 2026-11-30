"""Массовые проверки: неизменяемый набор без UAC и без настоящего чтения памяти."""
import copy
import threading
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from processmanager import memdeep, memscan
from service import toolbatch, toolbroker, toolclient, toolops, toolprocesses, toolviews

OWNER = ("S-1-5-21-1-2-3-1001", 2, 100)


def job(action, **request):
    return toolbroker.Job(OWNER, action, request=request)


def plan(operations, names=("normal.exe", "lsass.exe", "lsaiso.exe")):
    refs = [operations.catalog.issue(OWNER, "process",
            {"pid": 200 + i, "created": 10.0 + i, "birth": i, "name": name, "exe": name})
            for i, name in enumerate(names)]
    request = job("process.plan", refs=refs)
    return operations.run(request)["ref"], refs


def test_sensitive_batch_needs_no_uac_and_runs_entire_snapshot_once(monkeypatch):
    operations = toolops.Operations()
    ref, refs = plan(operations)
    calls = []
    monkeypatch.setattr(toolprocesses, "run", lambda ops, child: calls.append(child) or
                        asdict(memscan.MemResult("clean")))
    task = job("process.scan_batch", ref=ref, full=True, community=True)
    # Обновление описи не расширяет и не заменяет сохранённый набор.
    operations.catalog.clear(OWNER, "process")
    operations.catalog.issue(OWNER, "process", {"pid": 999, "name": "new.exe"})
    result = operations.run(task)
    assert [row["pid"] for row in result["items"]] == [200, 201, 202]
    assert not result["incomplete"] and len(calls) == 3
    assert all(not child.admin and child.action == "process.scan" and child.request["full"] and
               child.request["community"] for child in calls)
    with pytest.raises(PermissionError):
        operations.run(task)


def test_batch_is_owned_and_cannot_authorize_other_actions(monkeypatch):
    operations = toolops.Operations()
    ref, _ = plan(operations)
    with pytest.raises(PermissionError):
        operations.run(toolbroker.Job(("S-1-5-21-2-3-4-1001", 2, 100),
                       "process.scan_batch", request={"ref": ref}, admin=True))
    with pytest.raises(PermissionError):
        operations.catalog.get(OWNER, "process", ref)
    with pytest.raises(PermissionError):
        operations.run(job("process.terminate", ref=ref))


def test_batch_plan_rejects_foreign_expired_and_wrong_type_refs():
    operations = toolops.Operations()
    _, refs = plan(operations)
    operations.catalog.items[refs[0]].expires = 0
    with pytest.raises(PermissionError):
        operations.run(job("process.plan", refs=refs))
    ref = operations.catalog.issue(OWNER, "driver", {})
    with pytest.raises(PermissionError):
        operations.run(job("process.plan", refs=[ref]))


@pytest.mark.parametrize("args", [
    {"action": "process.plan", "refs": []},
    {"action": "process.plan", "refs": ["a" * 64] * 2049},
    {"action": "process.plan", "refs": ["a" * 64, "a" * 64]},
    {"action": "process.plan", "refs": [200]},
    {"action": "process.plan", "refs": ["a" * 64], "pid": 4},
    {"action": "process.scan_batch", "ref": "a" * 64, "full": 1},
    {"action": "process.memory_batch", "ref": "a" * 64, "address": 0},
])
def test_batch_does_not_accept_raw_targets_or_unbounded_options(args):
    with pytest.raises(ValueError):
        toolbroker.validate(args)


def test_normal_batch_needs_no_admin_and_cooperatively_cancels(monkeypatch):
    operations = toolops.Operations()
    ref, _ = plan(operations, ("one.exe", "two.exe"))
    task = job("process.scan_batch", ref=ref)
    def scan(ops, child):
        task.cancelled = True
        return asdict(memscan.MemResult("clean"))
    monkeypatch.setattr(toolprocesses, "run", scan)
    result = operations.run(task)
    assert len(result["items"]) == 1 and result["cancelled"] and result["incomplete"]


def test_maps_batch_is_bounded_and_does_not_export_modules_or_raw_bytes(monkeypatch):
    operations = toolops.Operations()
    ref, _ = plan(operations, ("normal.exe",))
    data = asdict(memdeep.MemoryReport(200, "normal.exe"))
    data["regions"] = [{"level": "normal"}] + [{"level": "suspicious"}] * 100
    data["modules"] = [{"name": "module"}]
    monkeypatch.setattr(toolprocesses, "run", lambda *args: copy.deepcopy(data))
    result = operations.run(job("process.memory_batch", ref=ref))
    report = result["items"][0]["result"]
    assert len(report["regions"]) == 64 and not report["modules"] and "bytes" not in report
    assert result["items"][0]["counts"]["suspicious"] == 100


def test_batch_keeps_per_process_errors_and_reports_resource_cutoff(monkeypatch):
    operations = toolops.Operations()
    ref, _ = plan(operations, ("normal.exe", "gone.exe"))
    def scan(*args):
        raise ValueError("PID reused")
    monkeypatch.setattr(toolprocesses, "run", scan)
    result = operations.run(job("process.scan_batch", ref=ref))
    assert all(row["result"]["status"] == "denied" for row in result["items"])
    ref, _ = plan(operations, ("normal.exe",))
    monkeypatch.setattr(toolbatch, "MAX_BYTES", 1)
    result = operations.run(job("process.scan_batch", ref=ref))
    assert result["incomplete"] and not result["items"]


@pytest.mark.parametrize("action", sorted(toolclient.NO_UAC_ACTIONS))
def test_client_never_prompts_for_no_uac_actions_even_with_old_backend(monkeypatch, action):
    import launcher
    from service import client
    monkeypatch.setattr(launcher, "CLIENT", object())
    calls = []
    states = iter([{"done": True, "output": "", "error": "old policy", "error_kind": "NeedAdmin"}])
    def call(op, **kwargs):
        calls.append((op, kwargs))
        return {"job": "first"} if op == "tool.start" else next(states) if op == "tool.poll" else True
    connection = SimpleNamespace(call=call, close=lambda: None)
    monkeypatch.setattr(client, "connect", lambda: connection)
    monkeypatch.setattr(toolclient, "_request_admin", lambda *a: pytest.fail("Запрещённый повторный UAC"))
    with pytest.raises(PermissionError, match="устаревшее"):
        toolclient.run(action, ref="a" * 64)
    assert [args["job"] for op, args in calls if op == "tool.release"] == ["first"]


def test_scan_extras_uses_same_batch_route(monkeypatch):
    from scanner import extras
    monkeypatch.setattr(toolclient, "available", lambda action: action == "process.scan_batch")
    calls, found = [], []
    monkeypatch.setattr(toolviews, "process_batch", lambda **kwargs: calls.append(kwargs) or {
        "items": [{"exe": "", "pid": 200, "name": "sample.exe",
                   "result": asdict(memscan.MemResult("match", ["FixedRule"]))}],
        "incomplete": False})
    monkeypatch.setattr(memscan, "by_signature", lambda result, exe: result)
    cancel = threading.Event()
    assert extras.scan_memory(lambda *args: found.append(args), cancel) == 1
    assert len(calls) == 1 and calls[0]["cancel"] is cancel and found[0][1] == "threat"


def test_approval_describes_batch_not_a_single_pid():
    from service.pipeserver import Client
    broker = toolbroker.ToolBroker()
    ref, _ = plan(broker.operations)
    caller = Client(100, "", sid=OWNER[0], session=2)
    ticket = broker.approvals.propose(caller, {"action": "process.scan_batch", "ref": ref}, True)["ticket"]
    admin = Client(300, "", sid="S-1-5-21-1-2-3-500", session=2, elevated=True)
    info = broker.approvals.info(admin, ticket)
    assert "3 процессов" in info["target"] and "без дампа" in info["target"]
