"""Подтверждения переживают перезапуск, но не дают GUI произвольной SYSTEM-записи."""
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

import trustseal
from service import toolbroker, toolops, tooltrust, trustclient

OWNER = ("S-1-5-21-111-222-333-1001", 2, 100)
OLD = b'{"lock/protection":false}'
NEW = b'{"lock/protection":true}'


@pytest.fixture
def sealed(tmp_path, monkeypatch):
    monkeypatch.setenv(trustseal.ENV_DIR, str(tmp_path / "seal"))
    monkeypatch.delenv(trustseal.ENV_OFF, raising=False)
    trustseal.reset_state()
    path = tmp_path / "cfg" / "secure_settings.json"
    path.parent.mkdir()
    path.write_bytes(OLD)
    assert trustseal.saved(path)
    trustseal.finish_first_run([path])
    path.write_bytes(NEW)
    trustseal.reset_state()
    assert trustseal.read(path) == OLD
    assert str(path) in trustseal.pending()
    yield path
    trustseal.reset_state()


def backend_writer(monkeypatch, *, interactive):
    def persist(path, digest, **kwargs):
        assert kwargs["interactive"] is interactive
        data = path.read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        # Подставное ядро: права меняются только в тесте над временной папкой.
        with monkeypatch.context() as patch:
            patch.setattr(trustseal, "can_write", lambda: True)
            trustseal.store_confirmed(path, data, trustseal.mirror_version(path))
        return True
    return persist


def test_non_elevated_accept_survives_restart_and_still_rejects_tampering(sealed, monkeypatch):
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    monkeypatch.setattr(trustclient, "persist", backend_writer(monkeypatch, interactive=True))
    digest = trustseal.candidate_digest(sealed)
    trustseal.accept(sealed, expected_sha256=digest)
    trustseal.reset_state()
    assert trustseal.read(sealed) == NEW and not trustseal.pending()
    sealed.write_bytes(b'{"lock/protection":false,"foreign":true}')
    trustseal.reset_state()
    assert trustseal.read(sealed) == NEW
    assert str(sealed) in trustseal.pending()


@pytest.mark.parametrize("admin", [False, True])
def test_failed_persistence_never_accepts_for_this_session(sealed, monkeypatch, admin):
    monkeypatch.setattr(trustseal, "can_write", lambda: admin)
    monkeypatch.setattr(trustseal, "_store", lambda *args: False)
    monkeypatch.setattr(trustclient, "persist", lambda *args, **kwargs: False)
    with pytest.raises(OSError):
        trustseal.accept(sealed)
    assert str(sealed) in trustseal.pending()
    assert str(sealed) not in trustseal._self_saved
    trustseal.reset_state()
    assert trustseal.read(sealed) == OLD


def test_backend_cannot_claim_success_without_updating_mirror(sealed, monkeypatch):
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    monkeypatch.setattr(trustclient, "persist", lambda *args, **kwargs: True)
    with pytest.raises(OSError, match="копия не обновлена"):
        trustseal.accept(sealed)
    assert str(sealed) in trustseal.pending()
    assert trustseal.read(sealed) == OLD


def test_own_save_uses_existing_authorization_without_prompt_and_survives_restart(sealed, monkeypatch):
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    monkeypatch.setattr(trustclient, "persist", backend_writer(monkeypatch, interactive=False))
    assert trustseal.saved(sealed)
    trustseal.reset_state()
    assert trustseal.read(sealed) == NEW and not trustseal.pending()


def test_changed_dialog_candidate_is_not_accepted(sealed, monkeypatch):
    digest = trustseal.candidate_digest(sealed)
    sealed.write_bytes(b'{"different":true}')
    monkeypatch.setattr(trustclient, "persist", lambda *a, **k: pytest.fail("Changed candidate"))
    with pytest.raises(ValueError, match="после показа"):
        trustseal.accept(sealed, expected_sha256=digest)
    assert trustseal.read(sealed) == OLD


def test_change_during_confirmation_is_not_trusted(sealed, monkeypatch):
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    persist = backend_writer(monkeypatch, interactive=True)
    def changed(path, digest, **kwargs):
        result = persist(path, digest, **kwargs)
        path.write_bytes(b'{"foreign":true}')
        return result
    monkeypatch.setattr(trustclient, "persist", changed)
    with pytest.raises(ValueError, match="во время подтверждения"):
        trustseal.accept(sealed)
    assert trustseal.read(sealed) == NEW  # только подтверждённый снимок, не поздняя подмена
    assert str(sealed) in trustseal.pending()


def test_other_instance_confirmation_clears_stale_pending(sealed):
    trustseal.store_confirmed(sealed, NEW, trustseal.mirror_version(sealed))
    assert trustseal.read(sealed) == NEW and not trustseal.pending()


def test_reject_failure_is_not_reported_as_success(sealed, monkeypatch):
    original = Path.write_bytes
    def denied(path, data):
        if path == sealed:
            raise PermissionError("test: denied")
        return original(path, data)
    monkeypatch.setattr(Path, "write_bytes", denied)
    with pytest.raises(PermissionError):
        trustseal.reject(sealed)
    assert str(sealed) in trustseal.pending()


def test_missing_local_file_can_be_restored_from_copy(sealed):
    sealed.unlink()
    assert trustseal.candidate_digest(sealed) == "missing"
    trustseal.reject(sealed)
    assert sealed.read_bytes() == OLD


@pytest.fixture
def upgrade_profile(tmp_path, monkeypatch):
    """Моделируем обновление поверх старого профиля без доступа к настоящей конфигурации."""
    import userdata
    from mainwindow import journal

    monkeypatch.setenv(trustseal.ENV_DIR, str(tmp_path / "seal"))
    monkeypatch.delenv(trustseal.ENV_OFF, raising=False)
    trustseal.reset_state()
    folder = tmp_path / "profile"
    folder.mkdir()
    for attr in ("EXCLUSIONS_FILE", "WHITELIST_FILE", "OVERRIDES_FILE", "SECURE_SETTINGS_FILE"):
        monkeypatch.setattr(userdata, attr, folder / getattr(userdata, attr).name)
    records, warnings = [], []
    monkeypatch.setattr(journal.activity, "record", lambda *a, **k: records.append(a))
    monkeypatch.setattr(journal, "QMessageBox", SimpleNamespace(
        warning=lambda *a: warnings.append(a)))
    monkeypatch.setattr(trustclient, "persist", lambda *a, **k: pytest.fail("Лишний запрос к ядру"))
    window = SimpleNamespace(add_event=lambda *a: None, refresh_dashboard=lambda: None)
    yield SimpleNamespace(path=userdata.EXCLUSIONS_FILE, warnings=warnings, records=records,
                          start=lambda: journal.JournalMixin.check_trust_files(window))
    trustseal.reset_state()


@pytest.mark.parametrize("filename", ["exclusions.json", "secure_settings.json", "overrides.json",
                                      "whitelist.json"])
def test_upgrade_missing_profile_restores_only_confirmed_bytes(upgrade_profile, monkeypatch, filename):
    ui = upgrade_profile
    path = ui.path.with_name(filename)
    data = b'{"network": {"example": {"title": "test"}}}\r\n'
    path.write_bytes(data)
    assert trustseal.saved(path)
    trustseal.finish_first_run([path])
    path.unlink()
    trustseal.reset_state()
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    ui.start()
    assert path.read_bytes() == data == trustseal._mirror(path).read_bytes()
    assert not ui.warnings and not trustseal.pending()
    assert len(ui.records) == 1 and "восстановлен" in ui.records[0][1]
    trustseal.reset_state()
    ui.start()
    assert not ui.warnings and len(ui.records) == 1 and not trustseal.pending()


def test_upgrade_absence_of_both_files_is_normal(upgrade_profile):
    ui = upgrade_profile
    ui.start()
    assert not ui.path.exists() and not ui.warnings and not ui.records


def test_missing_settings_do_not_reimport_unprotected_ini(upgrade_profile, monkeypatch):
    import userdata
    from ui import settings
    path = userdata.SECURE_SETTINGS_FILE
    path.write_bytes(NEW)
    assert trustseal.saved(path)
    path.unlink()
    trustseal.reset_state()
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    monkeypatch.setattr(settings, "store", lambda: pytest.fail("Повторный импорт из INI"))
    assert settings.get("lock/protection") is True
    assert not path.exists()
    upgrade_profile.start()
    assert path.read_bytes() == NEW
    assert not trustseal.pending()


def test_initialized_profile_does_not_invent_new_settings_from_ini(upgrade_profile, monkeypatch):
    import userdata
    from ui import settings
    trustseal.finish_first_run([upgrade_profile.path])
    monkeypatch.setattr(settings, "store", lambda: pytest.fail("Повторный импорт из INI"))
    assert settings.get("lock/protection") == settings.DEFAULTS["lock/protection"]
    assert not userdata.SECURE_SETTINGS_FILE.exists()
    upgrade_profile.start()
    assert not upgrade_profile.warnings and not trustseal.pending()


def test_first_profile_still_migrates_legacy_ini_once(upgrade_profile, monkeypatch):
    import userdata
    from ui import settings
    ini = SimpleNamespace(contains=lambda k: k == "lock/protection", value=lambda k: "true")
    monkeypatch.setattr(settings, "store", lambda: ini)
    assert settings.get("lock/protection") is True
    assert userdata.SECURE_SETTINGS_FILE.is_file()
    monkeypatch.setattr(settings, "store", lambda: pytest.fail("Повторный импорт из INI"))
    trustseal.reset_state()
    assert settings.get("lock/protection") is True


def test_recovery_does_not_replace_a_file_that_reappears(sealed):
    sealed.unlink()
    assert trustseal.read(sealed) == OLD
    sealed.write_bytes(NEW)
    with pytest.raises(FileExistsError):
        trustseal.restore_missing(sealed)
    assert sealed.read_bytes() == NEW and trustseal._mirror(sealed).read_bytes() == OLD
    assert str(sealed) in trustseal.pending()
    assert not list(sealed.parent.glob(".sbit-*"))


def test_recovery_does_not_trust_damaged_mirror_or_untrusted_root(sealed, monkeypatch):
    sealed.unlink()
    with monkeypatch.context() as patch:
        patch.setattr(trustseal, "root_trusted", lambda: False)
        with pytest.raises(PermissionError):
            trustseal.restore_missing(sealed)
    trustseal._mirror(sealed).write_bytes(b"not-json")
    with pytest.raises(ValueError):
        trustseal.restore_missing(sealed)
    assert not sealed.exists() and str(sealed) in trustseal.pending()


def test_file_disappears_while_confirmation_is_open(sealed):
    digest = trustseal.candidate_digest(sealed)
    sealed.unlink()
    with pytest.raises(ValueError, match="удалён"):
        trustseal.accept(sealed, expected_sha256=digest)
    assert trustseal._mirror(sealed).read_bytes() == OLD
    assert str(sealed) in trustseal.pending()


def job(action, *, ref=None, admin=False, owner=OWNER, **kwargs):
    return toolbroker.Job(owner, action, admin=admin,
                          request={**kwargs, **({"ref": ref} if ref else {})})


@pytest.fixture
def selected(sealed, monkeypatch):
    operations = toolops.Operations()
    monkeypatch.setattr(tooltrust, "snapshot", lambda job, handle: (
        sealed, sealed.read_bytes(), ["identity", "stamp"]))
    value = operations.run(job("trust.inspect", handle=42))
    return operations, value, sealed


def test_backend_requires_approval_and_single_owned_reference(selected):
    operations, value, path = selected
    assert value["sha256"] == hashlib.sha256(NEW).hexdigest()
    with pytest.raises(PermissionError):
        operations.run(job("trust.accept", ref=value["ref"]))
    with pytest.raises(PermissionError):
        operations.run(job("trust.accept", ref=value["ref"], admin=True, owner=("other", 2, 100)))
    result = operations.run(job("trust.accept", ref=value["ref"], admin=True))
    assert result == {"persisted": True, "sha256": value["sha256"]}
    assert trustseal._mirror(path).read_bytes() == NEW
    with pytest.raises(PermissionError):
        operations.run(job("trust.accept", ref=value["ref"], admin=True))


def test_backend_rechecks_source_and_protected_copy_after_approval(selected):
    operations, value, path = selected
    path.write_bytes(b'{"changed":true}')
    with pytest.raises(ValueError, match="после выбора"):
        operations.run(job("trust.accept", ref=value["ref"], admin=True))
    assert trustseal._mirror(path).read_bytes() == OLD
    path.write_bytes(NEW)
    trustseal._mirror(path).write_bytes(b'{"newer_mirror":true}')
    with pytest.raises(ValueError, match="копия изменилась"):
        operations.run(job("trust.accept", ref=value["ref"], admin=True))
    assert trustseal._mirror(path).read_bytes() == b'{"newer_mirror":true}'


@pytest.mark.parametrize("payload", [
    {"action": "trust.inspect", "path": r"C:\Windows\file"},
    {"action": "trust.inspect", "handle": True},
    {"action": "trust.inspect", "handle": 42, "sid": OWNER[0]},
    {"action": "trust.accept", "ref": "a" * 64, "content": "{}"},
    {"action": "trust.accept", "ref": "a" * 64, "target": "other"},
])
def test_trust_operations_reject_client_paths_data_and_identity(payload):
    with pytest.raises(ValueError):
        toolbroker.validate(payload)


@pytest.mark.parametrize("invalid", ["other_name", "other_directory", "other_owner", "reparse", "no_read"])
def test_snapshot_restricts_original_user_file_and_handle(tmp_path, monkeypatch, invalid):
    from service import scopedfs as fs, winapi
    root = tmp_path / "cfg"
    path = root / "secure_settings.json"
    if invalid == "other_name":
        path = root / "arbitrary.json"
    if invalid == "other_directory":
        path = tmp_path / "other" / path.name
    monkeypatch.setattr(tooltrust, "config_directory", lambda owner: root)
    monkeypatch.setattr(winapi, "take_handle", lambda pid, handle: 44)
    monkeypatch.setattr(winapi, "close", lambda handle: None)
    monkeypatch.setattr(winapi, "open_file", lambda *a: pytest.fail("Privileged path reopen"))
    monkeypatch.setattr(winapi, "handle_owner_sid", lambda handle: (
        "other" if invalid == "other_owner" else OWNER[0]))
    monkeypatch.setattr(fs, "local_path", lambda handle: path)
    def info(handle, **kwargs):
        assert kwargs == {"directory": False, "single": True}
        if invalid == "reparse":
            raise PermissionError("reparse")
    monkeypatch.setattr(fs, "info", info)
    monkeypatch.setattr(fs, "stamp", lambda handle: [1, 2, 3])
    def read(handle, maximum):
        assert maximum == tooltrust.MAX_BYTES
        if invalid == "no_read":
            raise PermissionError("no READ access in original handle")
        return NEW
    monkeypatch.setattr(fs, "read", read)
    with pytest.raises(PermissionError):
        tooltrust.snapshot(job("trust.inspect", handle=42), 42)


@pytest.mark.parametrize("frozen", [False, True])
def test_config_root_comes_from_original_pid_token_not_approver(tmp_path, monkeypatch, frozen):
    import sys
    import userdata
    from diag import edition
    from service import winapi
    import usercontext
    monkeypatch.setattr(sys, "frozen", frozen, raising=False)
    monkeypatch.setattr(edition, "is_test", lambda: True)
    opened, closed = [], []
    def open_token(process, flags, output):
        assert process == 77 and flags == winapi.TOKEN_QUERY
        output._obj.value = 88
        return True
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(
        OpenProcess=lambda flags, inherit, pid: opened.append(pid) or 77))
    monkeypatch.setattr(winapi, "advapi", lambda: SimpleNamespace(OpenProcessToken=open_token))
    monkeypatch.setattr(winapi, "close", closed.append)
    monkeypatch.setattr(winapi, "token_sid", lambda token: OWNER[0])
    monkeypatch.setattr(winapi, "session_of", lambda pid: OWNER[1])
    def folder(kind, token=None):
        assert token == 88 and kind == (usercontext.ROAMING if frozen else usercontext.LOCAL)
        return tmp_path
    monkeypatch.setattr(usercontext, "known_folder", folder)
    path = tooltrust.config_directory(OWNER)
    expected = (tmp_path / "StretchBitConfiguration-test" if frozen else
                tmp_path / "StretchBIT-gui" / userdata.source_key())
    assert path == expected
    assert opened == [OWNER[2]] and closed == [88, 77]


def test_client_fails_closed_without_backend_and_never_prompts_in_background(sealed, monkeypatch):
    import userdata
    from service import toolclient, passwordclient
    monkeypatch.setattr(userdata, "SECURE_SETTINGS_FILE", sealed)
    monkeypatch.setattr(toolclient, "available", lambda action: False)
    assert trustclient.persist(sealed, hashlib.sha256(NEW).hexdigest()) is False
    with pytest.raises(PermissionError, match="обновлённое ядро"):
        trustclient.persist(sealed, hashlib.sha256(NEW).hexdigest(), interactive=True)
    monkeypatch.setattr(toolclient, "available", lambda action: True)
    monkeypatch.setattr(passwordclient, "call", lambda *a, **k: False)
    monkeypatch.setattr(toolclient, "run", lambda *a, **k: pytest.fail("No background approval"))
    assert trustclient.persist(sealed, hashlib.sha256(NEW).hexdigest()) is False


@pytest.mark.parametrize("interactive", [False, True])
def test_client_sends_only_read_handle_and_reference(sealed, monkeypatch, interactive):
    import userdata
    from service import passwordclient, toolclient, winapi
    digest = hashlib.sha256(NEW).hexdigest()
    calls, closed = [], []
    monkeypatch.setattr(userdata, "SECURE_SETTINGS_FILE", sealed)
    monkeypatch.setattr(toolclient, "available", lambda action: True)
    monkeypatch.setattr(passwordclient, "call", lambda *a, **k: True)
    monkeypatch.setattr(winapi, "open_file", lambda path, access, share, creation: 42)
    monkeypatch.setattr(winapi, "close", closed.append)
    def run(action, **kwargs):
        calls.append((action, kwargs))
        if action == "trust.inspect":
            return {"ref": "a" * 64, "sha256": digest}
        return {"persisted": True, "sha256": digest}
    monkeypatch.setattr(toolclient, "run", run)
    assert trustclient.persist(sealed, digest, interactive=interactive)
    assert calls == [
        ("trust.inspect", {"handle": 42, "wait_busy": 5, "allow_approval": False}),
        ("trust.accept", {"ref": "a" * 64, "wait_busy": 5, "allow_approval": interactive}),
    ]
    assert closed == [42]


@pytest.mark.parametrize("scope,expected", [("settings", True), ("tools", False), ("protection", False)])
def test_only_settings_grant_authorizes_mirror_update(scope, expected):
    import threading
    from service.core import ServiceCore
    core = object.__new__(ServiceCore)
    core._lock = threading.RLock()
    core.config = {"launcher_allowed": True}
    core.password_auth = SimpleNamespace(valid=lambda client, requested: requested == scope)
    actors = []
    core.tool_broker = SimpleNamespace(
        start=lambda actor, args, permitted: actors.append(actor) or {"job": "mock"})
    client = SimpleNamespace(sid=OWNER[0], session=OWNER[1], pid=OWNER[2], elevated=False)
    core.op_tool_start(client, {"action": "trust.accept", "ref": "a" * 64})
    assert actors[0].elevated is expected
    assert (actors[0].sid, actors[0].session, actors[0].pid) == OWNER


@pytest.mark.parametrize("interactive", [False, True])
def test_backend_authorization_uses_settings_not_tools(monkeypatch, interactive):
    import launcher
    from service import client, toolclient, passwordclient
    monkeypatch.setattr(launcher, "CLIENT", object())
    calls = []
    states = iter([
        {"done": True, "output": "", "error": "approval", "error_kind": "NeedAdmin"},
        {"done": True, "output": "", "error": "", "result": "persisted"},
    ])
    def request(op, **kwargs):
        if op == "tool.start":
            return {"job": "a" * 64}
        if op == "tool.poll":
            return next(states)
        return True
    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(call=request, close=lambda: None))
    monkeypatch.setattr(passwordclient, "authorize_settings", lambda: calls.append("settings") or True)
    monkeypatch.setattr(passwordclient, "authorize_tools", lambda: pytest.fail("Wrong scope"))
    monkeypatch.setattr(toolclient, "_request_admin", lambda *a: pytest.fail("Unexpected UAC"))
    if interactive:
        assert toolclient.run("trust.accept", ref="b" * 64) == "persisted"
        assert calls == ["settings"]
    else:
        with pytest.raises(PermissionError):
            toolclient.run("trust.accept", ref="b" * 64, allow_approval=False)
        assert calls == []


def test_uac_approval_is_bound_to_source_user_and_snapshot(selected, monkeypatch):
    from service.pipeserver import Client
    operations, selection, path = selected
    broker = toolbroker.ToolBroker()
    broker.operations = operations
    origin = Client(sid=OWNER[0], session=OWNER[1], pid=OWNER[2], image="gui", elevated=False)
    admin = Client(sid="S-1-5-21-9-8-7-500", session=3, pid=200, image="helper", elevated=True)
    request = {"action": "trust.accept", "ref": selection["ref"]}
    ticket = broker.approvals.propose(origin, request, True)["ticket"]
    details = broker.approvals.info(admin, ticket)
    assert str(path) in details["target"] and selection["sha256"] in details["target"]
    assert details["requester"] == OWNER[0] and details["session"] == OWNER[1]
    with pytest.raises(PermissionError):
        broker.approvals.info(origin, ticket)
    started = []
    monkeypatch.setattr(broker, "start", lambda actor, args, permitted: (
        started.append((actor.sid, actor.session, actor.pid, actor.elevated, args)) or {"job": "a" * 64}))
    broker.approvals.approve(admin, ticket, True)
    assert started == [(*OWNER, True, request)]


def test_failed_ui_confirmation_does_not_log_success(sealed, monkeypatch):
    import userdata
    from mainwindow import journal as page
    records, warnings = [], []
    monkeypatch.setattr(userdata, "SECURE_SETTINGS_FILE", sealed)
    monkeypatch.setattr(trustseal, "can_write", lambda: False)
    monkeypatch.setattr(trustclient, "persist", lambda *a, **k: False)
    real_box = page.QMessageBox
    class Box:
        Icon, ButtonRole = real_box.Icon, real_box.ButtonRole
        def __init__(self, *args):
            self.buttons = []
        def __getattr__(self, name):
            return lambda *a, **k: None
        def addButton(self, name, role):
            self.buttons.append(name)
            return name
        def clickedButton(self):
            return self.buttons[1]  # «Принять»
        @staticmethod
        def warning(*args):
            warnings.append(args)
    monkeypatch.setattr(page, "QMessageBox", Box)
    monkeypatch.setattr(page.activity, "record", lambda *a, **k: records.append(a))
    window = SimpleNamespace(add_event=lambda *a: None, refresh_dashboard=lambda: None)
    page.JournalMixin.check_trust_files(window)
    assert warnings and warnings[-1][1] == "Подтверждение не сохранено"
    assert not any("приняты пользователем" in str(row) for row in records)
    assert str(sealed) in trustseal.pending()
