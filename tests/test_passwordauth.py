"""Новая авторизация: только mock DPAPI/identity и собственные temp-файлы."""
import base64
import concurrent.futures
import sys
from types import SimpleNamespace

import pytest

from service import passwordauth as auth
from service.passwordpolicy import ACCESS_VERSION, DEFAULT_HINT, DURATIONS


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
    admin = SimpleNamespace(elevated=True, session=2, sid="S-1-5-21-9-8-7-500")
    return manager, client, admin, now


def approve_settings(manager, client, admin):
    ticket = manager.propose_scope(client, "settings", 300)["ticket"]
    manager.approval(admin, ticket, approve=True)
    assert manager.result(client, ticket) == {"state": "approved"}


def enroll(manager, client, admin, secret="Secret-Test-1"):
    approve_settings(manager, client, admin)
    assert manager.create(client, secret) == {"created": True}


def test_creation_needs_current_uac_grant_for_same_settings_instance(store):
    manager, client, admin, now = store
    stranger = SimpleNamespace(**{**vars(client), "birth": 43})
    with pytest.raises(PermissionError):
        manager.create(client, "123")
    with pytest.raises(PermissionError):
        manager.change(client, DEFAULT_HINT, "123")
    ticket = manager.propose_scope(client, "btnUsb", 300)["ticket"]
    manager.approval(admin, ticket, approve=True)
    assert manager.valid(client, "settings")
    with pytest.raises(PermissionError):
        manager.create(stranger, "123")
    now[0] += 300
    with pytest.raises(PermissionError):
        manager.create(client, "123")
    assert not manager.path.exists()
    approve_settings(manager, client, admin)
    for invalid in ("аб", "a" * 65, "a\0b", None, 123):
        with pytest.raises(ValueError):
            manager.create(client, invalid)
    assert manager.create(client, "Аб3") == {"created": True}
    assert manager.status() == {"version": ACCESS_VERSION, "custom": True, "initialized": True}
    assert not manager.valid(client, "settings")
    payload = manager.path.read_bytes()
    assert payload.startswith(b"test-sealed:") and "Аб3".encode() not in crypt(payload, False)
    assert manager._load()["recovery"] is None
    manager.unlock(client, "Аб3", "settings", 300)
    with pytest.raises(PermissionError):
        manager.create(client, "456")
    assert manager.change(client, "Аб3", "x" * 64) == {"changed": True}


def test_default_password_never_grants_rights_without_uac(store):
    manager, client, admin, _ = store
    with pytest.raises(PermissionError, match="UAC"):
        manager.unlock(client, DEFAULT_HINT, "tools", 300)
    with pytest.raises(PermissionError, match="UAC"):
        manager.unlock(client, DEFAULT_HINT, "btnUsb", 300)
    ticket = manager.propose_scope(client, "btnUsb", 300)["ticket"]
    with pytest.raises(PermissionError):
        manager.approval(client, ticket, approve=True)
    assert not manager.valid(client, "btnUsb")
    manager.approval(admin, ticket, approve=True)
    assert manager.result(client, ticket)["state"] == "approved"
    assert manager.valid(client, "btnUsb")
    assert manager.valid(client, "btnDrivers")
    assert manager.valid(client, "tools")


def test_exit_uac_only_for_requester_once_without_grants(store):
    manager, client, admin, now = store
    ticket = manager.propose_exit(client)["ticket"]
    with pytest.raises(PermissionError):
        manager.approval(client, ticket, approve=True)
    with pytest.raises(PermissionError):
        manager.approval(SimpleNamespace(elevated=True, session=3), ticket, approve=True)
    manager.approval(admin, ticket, approve=True)
    other = SimpleNamespace(**{**vars(client), "birth": 99})
    with pytest.raises(PermissionError):
        manager.result(other, ticket)
    assert manager.result(client, ticket) == {"state": "approved"}
    with pytest.raises(PermissionError):
        manager.result(client, ticket)
    assert not manager.grants
    ticket = manager.propose_exit(client)["ticket"]
    now[0] += 181
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    enroll(manager, client, admin)
    with pytest.raises(PermissionError):
        manager.propose_exit(client)


def test_default_uac_scope_ticket_is_single_use_exact_and_expires(store):
    manager, client, admin, now = store
    ticket = manager.propose_scope(client, "exit", 300)["ticket"]
    manager.approval(admin, ticket, approve=True)
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    assert manager.valid(client, "exit")
    assert manager.valid(client, "settings") and manager.valid(client, "tools")
    now[0] += 300
    assert not manager.valid(client, "exit")
    with pytest.raises(ValueError):
        manager.propose_scope(client, "unknown", 300)
    with pytest.raises(ValueError):
        manager.propose_scope(client, ["exit"], 300)
    enroll(manager, client, admin)
    with pytest.raises(PermissionError):
        manager.propose_scope(client, "exit", 300)


def test_grant_is_exact_five_minutes_not_sliding_and_bound_to_birth_session(store):
    manager, client, admin, now = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "tools", 300)
    for changes in ({"birth": 43}, {"pid": 101}, {"session": 3}, {"sid": "other"}):
        assert not manager.valid(SimpleNamespace(**{**vars(client), **changes}), "tools")
    now[0] += 180
    assert manager.valid(client, "tools")
    assert manager.valid(client, "settings")
    now[0] += 120
    assert not manager.valid(client, "tools")


def test_change_needs_current_password_and_cannot_remove_it(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "settings", 300)
    with pytest.raises(PermissionError):
        manager.change(client, "wrong", "Another-Secret")
    for invalid in (None, "ab", "Secret-Test-1"):
        with pytest.raises(ValueError):
            manager.change(client, "Secret-Test-1", invalid)
    assert manager.valid(client, "settings")
    assert manager.change(client, "Secret-Test-1", "Ab3") == {"changed": True}
    assert not manager.valid(client, "settings")
    for wrong in (DEFAULT_HINT, "ab3"):
        with pytest.raises(PermissionError):
            manager.unlock(client, wrong, "settings", 300)
    assert manager.verify(client, "Ab3")


def test_verify_current_password_does_not_issue_grants_and_change_rechecks_it(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    assert manager.verify(client, "Secret-Test-1")
    assert not manager.valid(client, "settings") and not manager.valid(client, "tools")
    manager.change(client, "Secret-Test-1", "Changed-Elsewhere")
    with pytest.raises(PermissionError):
        manager.change(client, "Secret-Test-1", "New-Secret")


def test_reset_by_other_admin_is_atomic_revokes_every_grant_and_survives_restart(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    other = SimpleNamespace(**{**vars(client), "pid": 999})
    manager.unlock(client, "Secret-Test-1", "tools", 300)
    manager.unlock(other, "Secret-Test-1", "settings", 300)
    ticket = manager.propose_reset(client)["ticket"]
    stale = manager.propose_reset(other)["ticket"]
    assert manager.approval(admin, ticket) == {
        "requester": client.sid, "session": 2, "kind": "reset", "scope": "", "seconds": 0}
    assert manager.status()["custom"] and manager.valid(client, "tools")

    def reset_once():
        try:
            return manager.approval(admin, ticket, approve=True)["kind"]
        except PermissionError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: reset_once(), range(2)))
    assert results.count("reset") == 1 and results.count(None) == 1
    assert not manager.valid(client, "tools") and not manager.valid(other, "settings")
    assert not manager.valid(client, "settings")
    with pytest.raises(PermissionError):
        manager.result(other, ticket)
    assert manager.result(client, ticket) == {"state": "approved"}
    with pytest.raises(PermissionError):
        manager.result(client, ticket)
    with pytest.raises(PermissionError):
        manager.approval(admin, stale, approve=True)
    restarted = auth.PasswordAuth(manager.path.parent.parent, crypt=crypt,
                                  principal=manager.principal)
    assert restarted.status() == {"version": ACCESS_VERSION, "custom": False, "initialized": True}
    with pytest.raises(ValueError):
        restarted.propose_reset(client)
    with pytest.raises(PermissionError):
        restarted.create(client, "123")
    with pytest.raises(PermissionError):
        restarted.unlock(client, "Secret-Test-1", "settings", 300)
    enroll(restarted, client, admin, "456")


def test_reset_rejects_wrong_session_non_admin_abandon_expired_and_stale(store):
    manager, client, admin, now = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "settings", 300)
    ticket = manager.propose_reset(client)["ticket"]
    for actor in (client, SimpleNamespace(elevated=True, session=3)):
        with pytest.raises(PermissionError):
            manager.approval(actor, ticket, approve=True)
    with pytest.raises(PermissionError):
        manager.abandon(SimpleNamespace(**{**vars(client), "pid": 999}), ticket)
    manager.abandon(client, ticket)
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    ticket = manager.propose_reset(client)["ticket"]
    now[0] += 181
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    assert manager.valid(client, "settings") and manager.status()["custom"]
    ticket = manager.propose_reset(client)["ticket"]
    manager.change(client, "Secret-Test-1", "Another-Secret")
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)
    assert manager.verify(client, "Another-Secret")


def test_failed_reset_write_keeps_previous_password_and_permissions(store, monkeypatch):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "btnUsb", 300)
    ticket = manager.propose_reset(client)["ticket"]

    def fail(*args):
        raise OSError("disk")

    monkeypatch.setattr(auth.privatefiles, "write_bytes", fail)
    with pytest.raises(OSError, match="disk"):
        manager.approval(admin, ticket, approve=True)
    assert manager.verify(client, "Secret-Test-1")
    assert manager.valid(client, "btnUsb")
    assert manager.result(client, ticket) == {"state": "pending"}


def test_v1_credentials_remain_valid_but_code_cannot_reset(store):
    from service import protocol
    from service.core import ServiceCore
    manager, client, admin, _ = store
    manager._save({"version": 1, "password": auth.verifier("Existing"),
                   "recovery": auth.verifier("obsolete")})
    assert manager.verify(client, "Existing")
    assert "access.recover" not in protocol.OPS and not hasattr(ServiceCore, "op_access_recover")
    assert protocol.OPS["access.approve"] == protocol.ADMIN
    manager.change(client, "Existing", "New")
    assert manager._load()["recovery"] is None
    assert manager.verify(client, "New")


def test_rate_limit_shared_across_pids_does_not_lock_out_windows_admin(store):
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    for _ in range(5):
        with pytest.raises(PermissionError):
            manager.unlock(client, "wrong", "tools", 300)
    with pytest.raises(PermissionError, match="позже"):
        manager.verify(SimpleNamespace(**{**vars(client), "pid": 999}), "Secret-Test-1")
    ticket = manager.propose_reset(client)["ticket"]
    manager.approval(admin, ticket, approve=True)
    assert manager.failures == 0 and not manager.status()["custom"]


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


def test_legacy_reset_through_service_has_no_password_argument(store, tmp_path):
    from service.core import ServiceCore
    manager, client, admin, _ = store
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    assert not manager.status()["initialized"]
    with pytest.raises(ValueError):
        core.op_access_propose_reset(client, {"code": "obsolete"})
    with pytest.raises(ValueError):
        core.op_access_create(client, {"new": "abc", "current": "ignored"})
    args = core.op_access_propose_reset(client, {})
    with pytest.raises(PermissionError):
        core.op_access_approve(client, args)
    core.op_access_approve(admin, args)
    assert core.op_access_result(client, args) == {"state": "approved"}
    assert manager.status()["initialized"] and not manager.status()["custom"]


def test_core_reuses_session_only_for_supported_actions(store, tmp_path):
    from service.core import ServiceCore
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    seen = []
    core.tool_broker.start = lambda actor, args, allowed: seen.append(actor.elevated) or {"job": "mock"}
    core.op_tool_start(client, {"action": "drivers.disable"})
    manager.unlock(client, "Secret-Test-1", "settings", 900)
    for action in (*sorted(auth.TOOL_ACTIONS), "trust.accept", "autoruns.disable"):
        core.op_tool_start(client, {"action": action})
    assert seen == [False, True, True, True, True, True, False]
    assert core.handle(client, "access.revoke", {})
    core.op_tool_start(client, {"action": "drivers.disable"})
    assert seen[-1] is False


def test_protection_grant_does_not_unlock_unrelated_weakening(store, tmp_path):
    from service.core import Refused, ServiceCore
    manager, client, admin, _ = store
    enroll(manager, client, admin)
    manager.unlock(client, "Secret-Test-1", "protection", 300)
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    core.config["lock_protection"] = True
    core.check_weaken(client, "protection")
    with pytest.raises(Refused):
        core.check_weaken(client)
    core.check_weaken(client, "network")

    manager.revoke(client)
    with pytest.raises(Refused):
        core.check_weaken(client, "network")


@pytest.mark.parametrize("seconds", [300, 900, 1800, 3600, 10800, 28800, 43200, 86400])
@pytest.mark.parametrize("uac", [False, True])
def test_one_session_for_every_function_expires_at_chosen_deadline(store, seconds, uac):
    manager, client, admin, now = store
    if uac:
        ticket = manager.propose_scope(client, "tools", seconds)["ticket"]
        assert manager.approval(admin, ticket)["seconds"] == seconds
        assert manager.remaining_ms(client) == 0
        now[0] += 80
        manager.approval(admin, ticket, approve=True)
        assert manager.result(client, ticket) == {"state": "approved"}
    else:
        enroll(manager, client, admin)
        assert manager.unlock(client, "Secret-Test-1", "exit", seconds)["seconds"] == seconds
    assert manager.remaining_ms(client) == seconds * 1000
    now[0] += seconds - 1
    assert all(manager.valid(client, scope) for scope in auth.SCOPES)
    assert manager.remaining_ms(client) == 1000
    now[0] += 1
    assert not any(manager.valid(client, scope) for scope in auth.SCOPES)
    assert manager.remaining_ms(client) == 0


@pytest.mark.parametrize("value", [None, "300", True, 300.0, -1, 0, 301, 86401, {}, []])
def test_only_explicit_duration_values_accepted_by_core(store, value):
    manager, client, admin, _ = store
    assert list(DURATIONS) == [300, 900, 1800, 3600, 10800, 28800, 43200, 86400]
    with pytest.raises(ValueError):
        manager.propose_scope(client, "tools", value)
    with pytest.raises(ValueError):
        manager.unlock(client, DEFAULT_HINT, "tools", value)
    assert not manager.pending and not manager.grants


def test_revoke_only_affects_calling_instance_and_disarms_pending_uac(store):
    manager, client, admin, _ = store
    other = SimpleNamespace(**{**vars(client), "birth": 999})
    approve_settings(manager, client, admin)
    approve_settings(manager, other, admin)
    ticket = manager.propose_scope(client, "tools", 86400)["ticket"]
    manager.revoke(client)
    assert not manager.valid(client, "settings")
    assert manager.valid(other, "tools")
    with pytest.raises(PermissionError):
        manager.approval(admin, ticket, approve=True)


def test_service_refuses_old_untimed_requests_or_change_of_uac_duration(store, tmp_path):
    from service.core import ServiceCore
    manager, client, admin, _ = store
    core = ServiceCore(tmp_path / "core", monitor_factory=lambda *a: None)
    core.password_auth = manager
    for op, args in [("unlock", {"password": "old", "scope": "settings"}),
                     ("propose", {"scope": "tools"}), ("revoke", {"pid": 42}),
                     ("remaining", {"sid": "other"})]:
        with pytest.raises(ValueError):
            core.handle(client, "access." + op, args)
    ticket = core.handle(client, "access.propose", {"scope": "btnUsb", "seconds": 900})
    with pytest.raises(ValueError):
        core.handle(admin, "access.approve", dict(ticket, seconds=86400))
    core.handle(admin, "access.approve", ticket)
    assert core.handle(client, "access.remaining", {}) == 900000
    assert manager.create(client, "123")["created"]
