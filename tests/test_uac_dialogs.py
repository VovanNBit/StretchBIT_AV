"""После UAC в том же сеансе нет повторного вопроса. Только подставное ядро."""
import ctypes
import sys
from types import SimpleNamespace

import pytest

import deployment
import trustseal
import winacl
from service import client, elevate, passwordclient, toolclient, winapi

SID = "S-1-5-21-111-222-333-1001"
TICKET = "c" * 64


@pytest.fixture
def helper(monkeypatch):
    calls, prompts = [], []
    info = {"requester": SID, "session": 2, "state": "pending", "action": "trust.accept",
            "target": "secure_settings.json", "kind": "session", "scope": "settings", "seconds": 900}

    def call(op, *, ticket):
        assert ticket == TICKET
        calls.append(op)
        return info if op.endswith("approval_info") else True

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(trustseal, "is_admin", lambda: True)
    monkeypatch.setattr(winacl, "admin_only", lambda path: (True, ""))
    monkeypatch.setattr(deployment, "installed_with_service", lambda: True)
    monkeypatch.setattr(winapi, "current_sid", lambda: SID)
    monkeypatch.setattr(winapi, "session_of", lambda pid: 2)
    monkeypatch.setattr(winapi, "full_elevation", lambda: True)
    monkeypatch.setattr(elevate, "_uac_prompts_enabled", lambda **kwargs: True)
    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(
        call=call, close=lambda: calls.append("close")))
    box = SimpleNamespace(MessageBoxW=lambda *args: prompts.append(args) or 7)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(user32=box), raising=False)
    return SimpleNamespace(
        calls=calls, prompts=prompts, info=info,
        tool=lambda: toolclient.approve_main(["StretchBIT.exe", "--broker-approve", TICKET]),
        scope=lambda: passwordclient.approve_main(["StretchBIT.exe", "--password-approve", TICKET]))


@pytest.mark.parametrize("action", ["trust.accept", "drivers.disable", "journal.undo_batch", "vss.restore"])
def test_same_user_still_needs_broker_approval_without_duplicate_box(helper, action):
    helper.info["action"] = action
    assert helper.tool() == 0
    assert helper.calls == ["tool.approval_info", "tool.approve", "close"]
    assert not helper.prompts


def test_scope_after_elevation_has_no_second_question(helper):
    assert helper.scope() == 0
    assert helper.calls == ["access.approval_info", "access.approve", "close"]
    assert not helper.prompts


def test_exit_helper_confirms_only_exit_and_no_extra_prompt_after_uac(helper, monkeypatch):
    helper.info.update(kind="exit", scope="exit", seconds=0)
    assert helper.scope() == 0 and not helper.prompts
    assert helper.calls == ["access.approval_info", "access.approve", "close"]
    monkeypatch.setattr(elevate, "interactive_elevation", lambda info: False)
    assert helper.scope() == 5
    assert "Подтвердить выход из StretchBIT?" in helper.prompts[0][1]
    assert "всем функциям" not in helper.prompts[0][1]
    helper.info["seconds"] = 300
    assert helper.scope() == 5 and len(helper.prompts) == 1
    assert helper.calls.count("access.approve") == 1


def test_another_admin_in_requester_session_does_not_get_a_second_prompt(helper, monkeypatch):
    monkeypatch.setattr(winapi, "current_sid", lambda: "S-1-5-21-1-2-3-500")
    monkeypatch.setattr(winapi, "full_elevation", lambda: False)
    monkeypatch.setattr(elevate, "_uac_prompts_enabled", lambda *, other_account: other_account)
    assert helper.tool() == 0 and helper.scope() == 0
    assert not helper.prompts
    assert helper.calls == ["tool.approval_info", "tool.approve", "close",
                            "access.approval_info", "access.approve", "close"]


@pytest.mark.parametrize("admin_mode,user_mode,other,enabled,expected", [
    (5, 3, True, 1, True), (5, 1, True, 1, True), (5, 0, True, 1, False),
    (0, 3, False, 1, False), (5, 3, False, 1, True), (5, 3, True, 0, False),
])
def test_uac_policy_uses_the_right_prompt_setting(monkeypatch, admin_mode, user_mode,
                                                   other, enabled, expected):
    from contextlib import nullcontext
    settings = {"EnableLUA": enabled, "ConsentPromptBehaviorAdmin": admin_mode,
                "ConsentPromptBehaviorUser": user_mode}
    fake = SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=2, KEY_WOW64_64KEY=4, REG_DWORD=4,
                           OpenKey=lambda *args: nullcontext(settings),
                           QueryValueEx=lambda key, name: (key[name], 4))
    monkeypatch.setitem(sys.modules, "winreg", fake)
    assert elevate._uac_prompts_enabled(other_account=other) is expected


def test_another_admin_approves_only_original_snapshot_and_gui(helper, monkeypatch):
    from service import toolbroker
    from service.pipeserver import Client
    gui = Client(pid=101, sid=SID, session=2, image="gui", elevated=False)
    admin = Client(pid=202, sid="S-1-5-21-9-8-7-500", session=2, image="admin", elevated=True)
    monkeypatch.setattr(winapi, "current_sid", lambda: admin.sid)
    broker = toolbroker.ToolBroker()
    ref = broker.operations.catalog.issue((gui.sid, gui.session, gui.pid), "trust-file",
                                          {"path": "secure_settings.json", "sha256": "b" * 64})
    request = {"action": "trust.accept", "ref": ref}
    key = broker.approvals.propose(gui, request, True)["ticket"]
    jobs = []
    monkeypatch.setattr(broker, "start", lambda actor, args, permitted: (
        jobs.append((actor.sid, actor.session, actor.pid, args)) or {"job": "d" * 64}))

    def call(op, *, ticket):
        assert ticket == key
        if op == "tool.approval_info":
            return broker.approvals.info(admin, ticket)
        assert op == "tool.approve"
        return broker.approvals.approve(admin, ticket, True)

    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(call=call, close=lambda: None))
    args = ["StretchBIT.exe", "--broker-approve", key]
    assert toolclient.approve_main(args) == 0
    assert toolclient.approve_main(args) != 0
    assert not helper.prompts
    assert jobs == [(gui.sid, gui.session, gui.pid, request)]
    with pytest.raises(PermissionError):
        broker.approvals.result(admin, key)
    assert broker.approvals.result(gui, key)["job"] == "d" * 64


@pytest.mark.parametrize("reason", ["session", "unknown", "no_split", "silent", "policy_error"])
def test_explicit_decision_if_elevation_cannot_replace_the_question(helper, monkeypatch, reason):
    if reason == "session":
        helper.info["session"] = 3
    elif reason == "unknown":
        monkeypatch.setattr(winapi, "current_sid", lambda: "")
    elif reason == "no_split":
        monkeypatch.setattr(winapi, "full_elevation", lambda: False)
    elif reason == "silent":
        monkeypatch.setattr(elevate, "_uac_prompts_enabled", lambda **kwargs: False)
    else:
        def denied(**kwargs):
            raise PermissionError("test")
        monkeypatch.setattr(elevate, "_uac_prompts_enabled", denied)
    assert helper.tool() == 5
    assert helper.scope() == 5
    assert len(helper.prompts) == 2
    assert helper.calls == ["tool.approval_info", "tool.approval_reject", "close",
                            "access.approval_info", "close"]


def test_reset_by_other_admin_needs_no_duplicate_confirmation(helper, monkeypatch):
    helper.info.update(kind="reset", scope="")
    monkeypatch.setattr(winapi, "current_sid", lambda: "S-1-5-21-9-8-7-500")
    assert helper.scope() == 0
    assert helper.calls == ["access.approval_info", "access.approve", "close"]
    assert not helper.prompts


def test_reset_if_policy_silent_needs_explicit_consent(helper, monkeypatch):
    helper.info.update(kind="reset", scope="")
    monkeypatch.setattr(elevate, "_uac_prompts_enabled", lambda **kw: False)
    assert helper.scope() == 5
    assert len(helper.prompts) == 1 and "Снять пароль" in helper.prompts[0][1]
    assert helper.calls == ["access.approval_info", "close"]


def test_old_enrollment_ticket_rejected(helper):
    helper.info["kind"] = "password"
    assert helper.scope() == 5 and not helper.prompts
    assert helper.calls == ["access.approval_info", "close"]


def test_invalid_or_used_request_cannot_be_approved(helper):
    helper.info.update(state="approved", scope="unknown")
    assert helper.tool() == 5 and helper.scope() == 5
    assert helper.calls == ["tool.approval_info", "close", "access.approval_info", "close"]


def test_unelevated_helpers_cannot_approve(helper, monkeypatch):
    monkeypatch.setattr(trustseal, "is_admin", lambda: False)
    assert helper.tool() == 5 and helper.scope() == 5
    assert not helper.calls and not helper.prompts


def test_cancelled_uac_abandons_operation(monkeypatch):
    calls = []

    def call(op, **kwargs):
        calls.append(op)
        return {"ticket": TICKET}

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(elevate, "start", lambda args: None)
    with pytest.raises(PermissionError):
        toolclient._request_admin(SimpleNamespace(call=call), {"action": "trust.accept", "ref": "a" * 64})
    assert calls == ["tool.propose", "tool.approval_abandon"]
    monkeypatch.setattr(passwordclient, "call", call)
    with pytest.raises(passwordclient.ApprovalCancelled):
        passwordclient.reset_password()
    assert calls[-2:] == ["propose_reset", "abandon"]


def test_reset_only_passes_ticket_and_checks_receipt(monkeypatch):
    calls = []

    def call(op, **kwargs):
        calls.append((op, kwargs))
        return {"ticket": TICKET, "state": "approved"}

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(passwordclient, "call", call)
    monkeypatch.setattr(elevate, "start", lambda args: calls.append(args) or 42)
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(WaitForSingleObject=lambda *args: 0))
    monkeypatch.setattr(elevate, "exit_code", lambda handle: 0)
    passwordclient.reset_password()
    assert calls == [("propose_reset", {}), ["--password-approve", TICKET],
                     ("result", {"ticket": TICKET})]


@pytest.mark.parametrize("value,full", [(None, False), (1, False), (2, True), (3, False)])
def test_only_full_token_qualifies(monkeypatch, value, full):
    def token(kind):
        assert kind == 18
        return ctypes.create_string_buffer(value.to_bytes(4, "little")) if value else None
    monkeypatch.setattr(winapi, "_current_token_info", token)
    assert winapi.full_elevation() is full

def test_manual_uac_decision_shows_full_access_and_chosen_duration(helper, monkeypatch):
    monkeypatch.setattr(elevate, "_uac_prompts_enabled", lambda **kw: False)
    helper.info.update(scope="tools", seconds=86400)
    assert helper.scope() == 5
    assert "всем функциям" in helper.prompts[0][1] and "24 часа" in helper.prompts[0][1]
    assert "access.approve" not in helper.calls
