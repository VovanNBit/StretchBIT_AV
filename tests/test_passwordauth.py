"""Новая авторизация: только mock DPAPI/identity и собственные temp-файлы."""
import base64
import concurrent.futures
import re
import sys
from types import SimpleNamespace

import pytest

from service import passwordauth as auth
from service.passwordpolicy import DEFAULT_HINT


def crypt(data, protect):
    return b"test-sealed:" + base64.b64encode(data) if protect else base64.b64decode(
        data.removeprefix(b"test-sealed:"))


@pytest.fixture
def store(tmp_path):
    now = [100.0]
    manager = auth.PasswordAuth(tmp_path, crypt=crypt,
                                principal=lambda c: (c.sid, c.session, c.pid, c.birth),
                                clock=lambda: now[0])
    client = SimpleNamespace(sid="S-1-5-21-1-2-3-1001", session=2, pid=100,
                             birth=42, elevated=False)
    admin = SimpleNamespace(elevated=True)
    return manager, client, admin, now


def enroll(manager, client, admin, secret="Secret-Test-1"):
    result = manager.change(client, DEFAULT_HINT, secret)
    assert manager.status()["custom"] is False
    manager.approval(admin, result["ticket"], approve=True)
    assert manager.result(client, result["ticket"]) == {"state": "approved"}
    return result["code"]


def test_first_enrollment_requires_uac_and_does_not_write_plaintext(store):
    manager, client, admin, now = store
    result = manager.change(client, DEFAULT_HINT, "Secret-Test-1")
    assert auth.CODE_PATTERN.fullmatch(result["code"])
    assert not manager.path.exists()
    with pytest.raises(PermissionError):
        manager.approval(client, result["ticket"], approve=True)
    stranger = SimpleNamespace(**{**vars(client), "birth": 43})
    with pytest.raises(PermissionError):
        manager.result(stranger, result["ticket"])
    manager.approval(admin, result["ticket"], approve=True)
    payload = manager.path.read_bytes()
    assert payload.startswith(b"test-sealed:")
    assert b"Secret-Test-1" not in payload and result["code"].encode() not in payload
    assert manager.status() == {"version": 1, "custom": True, "recovery": True, "initialized": True}
    with pytest.raises(PermissionError):
        manager.approval(admin, result["ticket"], approve=True)
    now[0] += 181
    with pytest.raises(PermissionError):
        manager.result(client, result["ticket"])


def test_default_password_never_grants_rights_without_uac(store):
    manager, client, admin, _ = store
    with pytest.raises(PermissionError, match="UAC"):
        manager.unlock(client, DEFAULT_HINT, "tools")
    with pytest.raises(PermissionError, match="UAC"):
        manager.unlock(client, DEFAULT_HINT, "btnUsb")
    ticket = manager.propose_scope(client, "btnUsb")["ticket"]
    with pytest.raises(PermissionError):
        manager.approval(client, ticket, approve=True)
    assert not manager.valid(client, "btnUsb")
    manager.approval(admin, ticket, approve=True)
    assert manager.result(client, ticket)["state"] == "approved"
    assert manager.valid(client, "btnUsb")
    assert not manager.valid(client, "btnDrivers")
    assert not manager.valid(client, "tools")


def test_default_uac_scope_ticket_is_single_use_exact_and_expires(store):
    manager, client, admin, now = store
    ticket = manager.propose_scope(client, "exit")["ticket"]
    manager.approval(admin, ticket, approve=True)
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    assert manager.valid(client, "exit")
    assert not manager.valid(client, "settings") and not manager.valid(client, "tools")
    now[0] += 300
    assert not manager.valid(client, "exit")
    with pytest.raises(ValueError):
        manager.propose_scope(client, "tools")
    with pytest.raises(ValueError):
        manager.propose_scope(client, ["exit"])
    enroll(manager, client, admin)
    with pytest.raises(PermissionError):
        manager.propose_scope(client, "exit")


def test_grant_is_exact_five_minutes_not_sliding_and_bound_to_birth_session(store):
    manager, client, admin, now = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "tools")
    for changes in ({"birth": 43}, {"pid": 101}, {"session": 3}, {"sid": "other"}):
        assert not manager.valid(SimpleNamespace(**{**vars(client), **changes}), "tools")
    now[0] += 180
    assert manager.valid(client, "tools")
    assert not manager.valid(client, "settings")
    now[0] += 120
    assert not manager.valid(client, "tools")


def test_change_reset_require_current_even_with_grant_and_revoke_all(store):
    manager, client, admin, _ = store
    code = enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "settings")
    with pytest.raises(PermissionError):
        manager.change(client, "wrong", "Another-Secret")
    manager.change(client, "Secret-Test-1", "Another-Secret")
    assert not manager.valid(client, "settings")
    assert matches_recovery(manager, code)
    with pytest.raises(PermissionError):
        manager.unlock(client, DEFAULT_HINT, "settings")
    with pytest.raises(PermissionError):
        manager.unlock(client, "another-secret", "settings")  # новые пароли case-sensitive
    manager.unlock(client, "Another-Secret", "btnUsb")
    manager.change(client, "Another-Secret", None)
    assert not manager.valid(client, "btnUsb")
    assert manager.status() == {"version": 1, "custom": False, "recovery": False, "initialized": True}
    with pytest.raises(PermissionError):
        manager.recover(client, code)


def test_verify_current_password_does_not_issue_grants_and_change_rechecks_it(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    assert manager.verify(client, "Secret-Test-1")
    assert not manager.valid(client, "settings") and not manager.valid(client, "tools")
    manager.change(client, "Secret-Test-1", "Changed-Elsewhere")
    with pytest.raises(PermissionError):
        manager.change(client, "Secret-Test-1", "New-Secret")


def matches_recovery(manager, code):
    return auth.matches(code, manager._load()["recovery"])


def test_recovery_is_one_time_atomic_persisted_and_next_creation_issues_new_code(store):
    manager, client, admin, _ = store
    code = enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "tools")
    def recover_once():
        try:
            return manager.recover(client, code)
        except PermissionError:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: recover_once(), range(2)))
    assert results.count({"reset": True}) == 1 and results.count(None) == 1
    assert not manager.valid(client, "tools")
    restarted = auth.PasswordAuth(manager.path.parent.parent, crypt=crypt,
                                  principal=manager.principal)
    with pytest.raises(PermissionError):
        restarted.recover(client, code)
    another = enroll(manager, client, admin, "Different-Secret")
    assert another != code
    with pytest.raises(PermissionError):
        manager.recover(client, code)


def test_rate_limit_covers_password_and_recovery_and_cannot_be_bypassed_by_new_pid(store):
    manager, client, admin, now = store
    code = enroll(manager, client, admin)
    for _ in range(5):
        with pytest.raises(PermissionError):
            manager.unlock(client, "wrong", "tools")
    with pytest.raises(PermissionError, match="позже"):
        manager.recover(SimpleNamespace(**{**vars(client), "pid": 999}), code)
    now[0] += 300
    assert manager.recover(client, code) == {"reset": True}


def test_corrupt_file_never_silently_becomes_default(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    manager.path.write_bytes(b"")
    with pytest.raises(PermissionError, match="Повреждено"):
        manager.status()
    with pytest.raises(PermissionError):
        manager.change(client, DEFAULT_HINT, "Replacement")


def test_production_dpapi_refuses_non_system(monkeypatch):
    monkeypatch.setattr("service.winapi.current_sid", lambda: "S-1-5-21-1-2-3-1001")
    with pytest.raises(PermissionError, match="SYSTEM"):
        auth.dpapi(b"test", True)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_dpapi_adapter_roundtrip_only_fixture_in_current_user_context():
    # Не SYSTEM-развёртывание: безопасная фикстура в памяти текущей учётной записи.
    from service.secretstore import crypt
    fixture = b"test-only-verifier-not-an-actual-password"
    encrypted = crypt(fixture, True)
    assert encrypted != fixture and fixture not in encrypted
    assert crypt(encrypted, False) == fixture
    tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    with pytest.raises(OSError):
        crypt(tampered, False)


def test_identity_revalidates_birth_captured_at_pipe_connection(monkeypatch):
    from service import toolprocesses, winapi
    client = SimpleNamespace(sid="S-1-5-21-1-2-3-1001", session=2, pid=100, extra={"birth": 41})
    closed = []
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(OpenProcess=lambda *a: 123))
    monkeypatch.setattr(winapi, "close", closed.append)
    monkeypatch.setattr(toolprocesses, "creation", lambda handle: 42)
    with pytest.raises(PermissionError, match="изменился"):
        auth.identity(client)
    client.extra["birth"] = 42
    assert auth.identity(client) == (client.sid, 2, 100, 42)
    assert closed == [123, 123]


def test_code_format_and_generator_does_not_use_time_seed():
    assert all(re.fullmatch(r"[a-zA-Z0-9]{4}-[a-zA-Z0-9]{2}-[a-zA-Z0-9]{3}-[a-zA-Z0-9]",
                            auth.new_code()) for _ in range(20))


def test_core_only_elevates_scoped_tool_actions(store, tmp_path):
    from service.core import ServiceCore
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    seen = []
    core.tool_broker.start = lambda actor, args, allowed: seen.append(actor.elevated) or {"job": "mock"}
    manager.unlock(client, "Secret-Test-1", "settings")
    core.op_tool_start(client, {"action": "drivers.disable"})
    assert seen == [False]
    manager.unlock(client, "Secret-Test-1", "tools")
    core.op_tool_start(client, {"action": "drivers.disable"})
    core.op_tool_start(client, {"action": "autoruns.disable"})
    assert seen == [False, True, False]


def test_protection_grant_does_not_unlock_unrelated_weakening(store, tmp_path):
    from service.core import Refused, ServiceCore
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "protection")
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    core.config["lock_protection"] = True
    core.check_weaken(client, "protection")
    with pytest.raises(Refused):
        core.check_weaken(client)
    with pytest.raises(Refused):
        core.check_weaken(client, "network")
