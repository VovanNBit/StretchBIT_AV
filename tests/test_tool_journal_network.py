"""Откат и локальная диагностика через брокер, без реальных изменений Windows/сети."""
import copy
from types import SimpleNamespace

import pytest

from service import toolbroker, toolclient, toolnetwork, toolops
from service.toolpermissions import NeedAdmin

OWNER = ("S-1-5-21-1-2-3-1001", 2, 100)


def job(action, **request):
    return toolbroker.Job(OWNER, action, request=request)


@pytest.fixture
def journal_rows(monkeypatch):
    from recovery import journal
    rows = [{"id": str(i) * 32, "op": "tool.recovery", "undone": False,
             "data": {"tool_owner": OWNER[0], "tool_admin_undo": True}} for i in (1, 2)]
    calls = []
    monkeypatch.setattr(journal, "read_all", lambda: copy.deepcopy(rows))
    monkeypatch.setattr(journal, "undo", lambda key: calls.append(key) or "restored")
    return toolops.Operations(), rows, calls


def test_journal_batch_has_one_approval_and_uses_only_server_records(journal_rows):
    operations, rows, calls = journal_rows
    ref = operations.run(job("journal.plan", ids=[row["id"] for row in rows]))["ref"]
    task = job("journal.undo_batch", ref=ref)
    with pytest.raises(NeedAdmin):
        operations.run(task)
    assert not calls
    task.admin = True
    result = operations.run(task)
    assert result["undone"] == calls == [row["id"] for row in rows]
    with pytest.raises(PermissionError):
        operations.run(task)


def test_journal_batch_rejects_other_users_and_changed_records_before_any_undo(journal_rows):
    operations, rows, calls = journal_rows
    rows[1]["data"]["tool_owner"] = "S-1-5-18"
    with pytest.raises(PermissionError):
        operations.run(job("journal.plan", ids=[row["id"] for row in rows]))
    rows[1]["data"]["tool_owner"] = OWNER[0]
    ref = operations.run(job("journal.plan", ids=[row["id"] for row in rows]))["ref"]
    rows[1]["data"]["changed"] = True
    task = job("journal.undo_batch", ref=ref)
    task.admin = True
    with pytest.raises(ValueError):
        operations.run(task)
    assert not calls


def test_journal_batch_does_not_authorize_local_unsigned_or_legacy_actions(journal_rows):
    operations, rows, calls = journal_rows
    rows[0]["op"] = "reg_restore"
    with pytest.raises(PermissionError):
        operations.run(job("journal.plan", ids=[rows[0]["id"]]))
    assert not calls


def test_wfp_diagnostic_is_fixed_local_command_with_private_temporary_output(monkeypatch, tmp_path):
    import privatefiles
    import programfiles
    import syscmd
    from recovery import journal
    from vpn import netdiag
    calls = []
    monkeypatch.setattr(journal, "BACKUP_DIR", tmp_path)
    monkeypatch.setattr(privatefiles, "protect_directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(programfiles, "mkdir", lambda path: path.mkdir())
    monkeypatch.setattr(toolops, "_trusted_parent", lambda path: None)
    monkeypatch.setattr(netdiag, "parse_wfp_blocks", lambda text: [("WireGuard PRIVATE_PROFILE", 3)])
    def run(args, **kwargs):
        calls.append(args)
        from pathlib import Path
        Path(args[-1].removeprefix("file=")).write_text("fixture")
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(toolnetwork.subprocess, "run", run)
    result = toolops.Operations().run(job("network.wfp"))
    assert result == [("wireguard", 3)] and "PRIVATE_PROFILE" not in str(result)
    assert calls[0][:4] == [syscmd.system_exe("netsh.exe"), "wfp", "show", "filters"]
    assert not list(tmp_path.iterdir())


def test_busy_start_is_retried_but_sent_job_is_not_duplicated(monkeypatch):
    import launcher
    from service import client
    monkeypatch.setattr(launcher, "CLIENT", object())
    starts, polls = [], []
    def call(op, **kwargs):
        if op == "tool.start":
            starts.append(kwargs)
            if len(starts) == 1:
                raise client.ToolBusyRemote("busy")
            return {"job": "job"}
        if op == "tool.poll":
            polls.append(kwargs)
            return {"done": True, "output": "", "error": "", "result": "ok"}
        return True
    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(call=call, close=lambda: None))
    monkeypatch.setattr(toolclient.time, "sleep", lambda seconds: None)
    assert toolclient.run("network.wfp", wait_busy=1) == "ok"
    assert len(starts) == 2 and len(polls) == 1


def test_repeated_need_admin_never_causes_a_second_uac(monkeypatch):
    import launcher
    from service import client
    monkeypatch.setattr(launcher, "CLIENT", object())
    prompts = []
    def call(op, **kwargs):
        if op == "tool.start":
            return {"job": "first"}
        if op == "tool.poll":
            return {"done": True, "output": "", "error": "again", "error_kind": "NeedAdmin"}
        return True
    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(call=call, close=lambda: None))
    monkeypatch.setattr(toolclient, "_request_admin", lambda *args: prompts.append(True) or "approved")
    monkeypatch.setattr("service.passwordclient.authorize_tools", lambda: False)
    with pytest.raises(PermissionError):
        toolclient.run("drivers.disable", ref="a" * 64)
    assert prompts == [True]
