"""Диалоги Qt без настоящих паролей, UAC и системных операций."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QLineEdit, QToolButton, QWidget

from service.passwordpolicy import ACCESS_VERSION, DURATIONS
from ui import access, passworddialogs as dialogs


@pytest.fixture(autouse=True)
def isolate_session(monkeypatch):
    monkeypatch.setattr(access, "_session_active", False)
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *args: pytest.fail(str(args[-1])))


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize("new", [False, True])
def test_eye_is_inside_right_edge_and_clicks_toggle_masking(app, new):
    dialog = dialogs.PasswordDialog(new=new)
    dialog.show()
    app.processEvents()
    field = dialog.edit
    assert dialog.findChildren(QLineEdit) == [field]
    field.setText("Аб3")
    button = field.findChild(QToolButton)
    assert button.isVisible() and button.geometry().center().x() > field.width() * 0.8
    assert not button.icon().isNull() and button.toolTip() == "Показать пароль"
    assert field.echoMode() == QLineEdit.EchoMode.Password and field.displayText() != "Аб3"
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    assert field.displayText() == "Аб3" and button.toolTip() == "Скрыть пароль"
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    assert field.displayText() != field.text() and field.text() == "Аб3"
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    field.clear()
    assert not field.text() and not field.isUndoAvailable()
    assert field.echoMode() == QLineEdit.EchoMode.Password and not button.isChecked()
    dialog.reject()


def test_password_prompt_has_reset_hyperlink_below_input(app):
    dialog = dialogs.PasswordDialog()
    labels = dialog.findChildren(QLabel)
    link = next(label for label in labels if 'href="reset"' in label.text())
    assert "Не помните пароль" in link.text() and "color:" in link.text()
    assert dialog.layout().indexOf(link) == dialog.layout().indexOf(dialog.edit) + 1
    dialog.close()


def test_legacy_disabled_default_never_shows_hint(app, monkeypatch):
    from types import SimpleNamespace
    seen = []
    original = dialogs.PasswordDialog
    class Prompt(original):
        def exec(self):
            seen.append(self.edit.placeholderText())
            self.edit.setText("Legacy-Secret")
            return QDialog.DialogCode.Accepted
    gate = SimpleNamespace(legacy=lambda: object(), has_default=lambda: False,
                           check=lambda typed, **kw: typed == "Legacy-Secret")
    monkeypatch.setattr(dialogs, "PasswordDialog", Prompt)
    monkeypatch.setattr(dialogs, "call", lambda *a, **kw: {"version": ACCESS_VERSION, "custom": False})
    assert dialogs.authorize(None, "settings", gate=gate, reuse=False)
    assert seen == [""]


def test_change_password_uses_two_windows_checks_current_first_and_has_no_links(app, monkeypatch):
    from ui.pages import DebugPage
    events = []
    class Gate:
        def has_own_password(self):
            return True
        def has_default(self):
            return False
        def verify(self, typed):
            events.append(("verify", typed))
            if typed == "wrong":
                raise PermissionError("Неверный текущий пароль")
            return True
        def change(self, current, new):
            events.append(("change", current, new))
            return ""
    page = DebugPage(None, Gate())
    attempts = [0]
    def execute(dialog):
        assert not any('href="reset"' in label.text() for label in dialog.findChildren(QLabel))
        edits = dialog.findChildren(QLineEdit)
        assert len(edits) == 1 and isinstance(edits[0], dialogs.PasswordEdit)
        if dialog.windowTitle() == "Подтвердите текущий пароль":
            edits[0].setText("wrong" if attempts[0] == 0 else "Current-Secret")
            attempts[0] += 1
        else:
            assert events == [("verify", "wrong"), ("verify", "Current-Secret")]
            edits[0].setText("New-Secret")
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(QDialog, "exec", execute)
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *a: None)
    monkeypatch.setattr(dialogs.QMessageBox, "information", lambda *a: None)
    page.set_password()
    assert events == [("verify", "wrong"), ("verify", "Current-Secret"),
                      ("change", "Current-Secret", "New-Secret")]
    page.close()


def test_change_password_cancel_first_stage_never_opens_new_password_window(app, monkeypatch):
    from types import SimpleNamespace
    from ui.pages import DebugPage
    gate = SimpleNamespace(has_own_password=lambda: True, has_default=lambda: False,
                           verify=lambda *a: pytest.fail("Не проверять отменённый ввод"),
                           change=lambda *a: pytest.fail("Не менять после отмены"))
    page = DebugPage(None, gate)
    def cancel(dialog):
        assert isinstance(dialog, dialogs.PasswordDialog)
        assert dialog.reset_label is None
        return QDialog.DialogCode.Rejected
    monkeypatch.setattr(QDialog, "exec", cancel)
    page.set_password()
    page.close()


def test_creation_uses_one_field_no_current_password_or_confirmation(app, monkeypatch):
    from types import SimpleNamespace
    from ui.pages import DebugPage
    events = []
    gate = SimpleNamespace(has_own_password=lambda: "Аб3" in events, create=events.append)
    page = DebugPage(None, gate)

    def execute(dialog):
        assert dialog.windowTitle() == "Добавить свой пароль"
        assert dialog.reset_label is None
        assert dialog.findChildren(QLineEdit) == [dialog.edit]
        assert isinstance(dialog.edit, dialogs.PasswordEdit)
        assert any("от 3 до 64" in label.text() for label in dialog.findChildren(QLabel))
        dialog.edit.setText("Аб3")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(QDialog, "exec", execute)
    monkeypatch.setattr(dialogs.QMessageBox, "information", lambda *args: events.append(args[2]))
    page.btn_set_password.click()
    assert events == ["Аб3", "Пароль успешно добавлен."]
    assert page.btn_set_password.text() == "Сменить свой пароль"
    assert page.btn_remove_password.isEnabled()
    assert not page.findChild(dialogs.PasswordDialog).edit.text()
    page.close()


@pytest.mark.parametrize("scope", ["settings", "exit"])
@pytest.mark.parametrize("cancel", [True, False])
def test_reset_link_never_authorizes_original_action(app, monkeypatch, cancel, scope):
    from service import passwordclient
    window = QWidget()
    window.show()
    access.opened(window, "btnUsb")
    access.session_started()
    monkeypatch.setattr(passwordclient, "call", lambda *a, **kwargs: True)
    monkeypatch.setattr(access.cfg, "get", lambda key: key == "lock/usb")
    events = []

    def reset():
        events.append("uac")
        if cancel:
            raise passwordclient.ApprovalCancelled()

    def status(op, **kwargs):
        assert op == "status"
        return {"version": ACCESS_VERSION, "custom": True}

    def trigger(dialog):
        dialog.edit.setText("forgotten")
        dialog.reset_label.linkActivated.emit("reset")
        assert not dialog.edit.text()
        assert dialog.result() == QDialog.DialogCode.Rejected
        return dialog.result()

    bridge = dialogs.install_bridge()
    def notified():
        events.append("reset")

    bridge.password_reset.connect(notified)
    monkeypatch.setattr(passwordclient, "reset_password", reset)
    monkeypatch.setattr(dialogs, "call", status)
    monkeypatch.setattr(dialogs.PasswordDialog, "exec", trigger)
    try:
        assert not dialogs.authorize(window, scope, reuse=False)
        assert events == (["uac"] if cancel else ["uac", "reset"])
        assert window.isVisible() is cancel
        assert access.retained(window, "btnUsb") is cancel
        assert access._session_active is cancel
    finally:
        bridge.password_reset.disconnect(notified)
        window.close()


def test_settings_remove_button_uses_same_windows_reset(app, monkeypatch):
    from types import SimpleNamespace
    from ui.pages import DebugPage
    events = []
    page = DebugPage(None, SimpleNamespace(has_own_password=lambda: not events))
    monkeypatch.setattr("service.passwordclient.reset_password", lambda: events.append("reset"))
    page.btn_remove_password.click()
    assert events == ["reset"]
    assert not page.btn_remove_password.isEnabled()
    assert page.btn_set_password.text() == "Добавить свой пароль"
    page.close()


def test_open_window_cannot_outlive_shared_access(app, monkeypatch):
    granted = [True]
    monkeypatch.setattr(access, "temporary", lambda scope: granted[0])
    window = QWidget()
    window.show()
    access.opened(window, "btnUsb")
    assert access.retained(window, "btnUsb")
    granted[0] = False
    assert not access.retained(window, "btnUsb")
    assert not access.retained(window, "btnDrivers")
    window.hide()
    window.show()
    assert not access.retained(window, "btnUsb")
    window.close()


def test_ui_request_reuses_session_before_opening_a_prompt(app, monkeypatch):
    calls = []

    def call(op, **args):
        calls.append((op, args))
        return {"version": ACCESS_VERSION, "custom": True} if op == "status" else True

    monkeypatch.setattr(dialogs, "call", call)
    monkeypatch.setattr(dialogs.PasswordDialog, "exec", lambda *a: pytest.fail("Повторный ввод"))
    assert dialogs.authorize(None, "btnUsb")
    assert calls == [("status", {}), ("valid", {"scope": "btnUsb"})]


@pytest.mark.parametrize("confirm", [False, True])
def test_uac_is_only_started_after_confirmation_and_uses_selected_duration(app, monkeypatch, confirm):
    calls = []
    original = QDialog.exec

    def execute(dialog):
        assert dialog.edit is None and not dialog.findChildren(QLineEdit)
        assert dialog.confirm.text() == "Разрешить"
        assert dialog.picker.currentData() == 300
        dialog.picker.setCurrentIndex(6)
        assert not calls
        QTimer.singleShot(0, dialog.confirm.click if confirm else dialog.reject)
        return original(dialog)

    monkeypatch.setattr(dialogs, "call", lambda op, **kw: False if op == "valid" else
                        {"version": ACCESS_VERSION, "custom": False})
    monkeypatch.setattr("service.passwordclient.approve_scope",
                        lambda scope, seconds: calls.append((scope, seconds)) or True)
    monkeypatch.setattr(dialogs.PasswordDialog, "exec", execute)
    assert dialogs.authorize(None, "tools") is confirm
    assert calls == ([("tools", 43200)] if confirm else [])
    assert access._session_active is confirm


def test_password_duration_above_field_and_compact_native_dialog(app):
    login = dialogs.PasswordDialog(timed=True)
    uac = dialogs.PasswordDialog(timed=True, uac=True)
    for dialog in (login, uac):
        dialog.show()
        app.processEvents()
        picker = dialog.picker
        assert picker.currentData() == 300
        assert [(picker.itemData(i), picker.itemText(i)) for i in range(picker.count())] == list(DURATIONS.items())
        assert not picker.isEditable()
    assert login.picker.geometry().bottom() < login.edit.geometry().top()
    assert uac.width() == login.width()
    assert uac.height() < login.height()
    login.reject()
    uac.reject()


def test_version_mismatch_does_not_offer_or_reuse_access(app, monkeypatch):
    seen = []
    monkeypatch.setattr(dialogs, "call", lambda op, **kw: {"version": 2, "custom": False})
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *args: seen.append(args[-1]))
    assert not dialogs.authorize(None, "tools")
    assert "обновите" in seen[0]


def test_custom_tool_retry_uses_password_not_uac(monkeypatch):
    from types import SimpleNamespace
    import launcher
    from service import client, toolclient
    monkeypatch.setattr(launcher, "CLIENT", object())
    states = iter([
        {"done": True, "output": "", "error": "approval", "error_kind": "NeedAdmin"},
        {"done": True, "output": "", "error": "", "result": "complete"},
    ])
    calls = []
    def request(op, **args):
        calls.append((op, args))
        if op == "tool.start":
            return {"job": "a" * 64}
        if op == "tool.poll":
            return next(states)
        return True
    monkeypatch.setattr(client, "connect", lambda: SimpleNamespace(call=request, close=lambda: None))
    monkeypatch.setattr("service.passwordclient.authorize_tools", lambda: True)
    monkeypatch.setattr(toolclient, "_request_admin", lambda *a: pytest.fail("UAC вместо пароля"))
    assert toolclient.run("vss.restore", ref="b" * 64) == "complete"
    assert len([op for op, args in calls if op == "tool.start"]) == 2


def test_legacy_migration_needs_current_password_and_uac_without_resurrecting_old_file(app, tmp_path, monkeypatch):
    from ui import debug_mode
    from service import passwordclient
    legacy = debug_mode.PasswordGate(tmp_path / "legacy.txt", default=("", ""))
    legacy.set_password("Legacy-Secret")
    state = {"version": ACCESS_VERSION, "initialized": False, "custom": False}
    requests, approvals = [], []
    def request(op, **args):
        if op == "status":
            return dict(state)
        requests.append((op, args))
        return {"created": True}
    monkeypatch.setattr(debug_mode, "PasswordGate", lambda **kwargs: legacy)
    monkeypatch.setattr(passwordclient, "call", request)
    monkeypatch.setattr(passwordclient, "approve_scope",
                        lambda scope, seconds: approvals.append((scope, seconds)) or True)
    gate = debug_mode.RemoteGate()
    with pytest.raises(PermissionError):
        gate.change("wrong", "New-Secret")
    with pytest.raises(ValueError):
        gate.change("Legacy-Secret", "Legacy-Secret")
    assert not requests and not approvals
    assert gate.check("Legacy-Secret", scope="settings", seconds=900)
    gate.change("Legacy-Secret", "New-Secret")
    assert requests == [("create", {"new": "New-Secret"})]
    assert approvals == [("settings", 900)] and legacy.path.exists()
    state["initialized"] = True  # даже после сброса/при custom=False старый файл не действует
    assert gate.legacy() is None


def test_cancelled_password_forms_released(app):
    parent = QWidget()
    for _ in range(5):
        dialog = dialogs.PasswordDialog(parent)
        dialog.edit.setText("synthetic")
        QTimer.singleShot(0, dialog.reject)
        assert not dialog.exec()
        assert not dialog.edit.text()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert not parent.findChildren(dialogs.PasswordDialog)


@pytest.mark.parametrize("fail", [False, True])
def test_authorization_releases_prompt_after_result_or_exception(app, monkeypatch, fail):
    parent = QWidget()

    def answer(self):
        self.edit.setText("synthetic")
        return QDialog.DialogCode.Accepted

    def fake_call(operation, **kw):
        if operation == "status":
            return {"version": ACCESS_VERSION, "custom": True}
        assert kw["password"] == "synthetic"
        if fail:
            raise RuntimeError("interrupted")
        return {"authorized": True}

    monkeypatch.setattr(dialogs.PasswordDialog, "exec", answer)
    monkeypatch.setattr(dialogs, "call", fake_call)
    if fail:
        with pytest.raises(RuntimeError):
            dialogs.authorize(parent, "settings", reuse=False)
    else:
        assert dialogs.authorize(parent, "settings", reuse=False)
    assert not parent.findChild(dialogs.PasswordDialog).edit.text()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert not parent.findChildren(dialogs.PasswordDialog)


def test_settings_end_to_end_uac_once_for_creation_then_password_and_reset(app, tmp_path, monkeypatch):
    from types import SimpleNamespace
    import launcher
    from service import passwordauth, passwordclient
    from service.core import ServiceCore
    from ui import debug_mode
    from ui.pages import DebugPage

    gui = SimpleNamespace(sid="user", session=2, elevated=False)
    admin = SimpleNamespace(sid="another-admin", session=2, elevated=True)
    core = ServiceCore(tmp_path, monitor_factory=lambda *args: None)
    core.password_auth = passwordauth.PasswordAuth(
        tmp_path, crypt=lambda data, protect: data, principal=lambda c: (c.sid, c.session, 101, 42))
    calls = []

    def request(op, **args):
        return core.handle(gui, op, args)

    def uac(ticket):
        info = core.handle(admin, "access.approval_info", {"ticket": ticket})
        calls.append((info["kind"], info["scope"]))
        core.handle(admin, "access.approve", {"ticket": ticket})
        assert request("access.result", ticket=ticket) == {"state": "approved"}

    monkeypatch.setattr(launcher, "CLIENT", SimpleNamespace(call=request))
    monkeypatch.setattr(passwordclient, "_request_uac", uac)
    legacy = debug_mode.PasswordGate(tmp_path / "legacy", default=("", ""))
    monkeypatch.setattr(debug_mode, "PasswordGate", lambda **kwargs: legacy)
    monkeypatch.setattr(dialogs.QMessageBox, "information", lambda *args: None)
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *args: pytest.fail(str(args[-1])))
    gate = debug_mode.RemoteGate()
    page = DebugPage(None, gate)
    # Настоящий цикл Qt. UAC без пароля, остальное с одной строкой.
    answers = iter(["Аб3", "Аб3", "Аб3", "New", None])
    original_exec = QDialog.exec

    def execute(dialog):
        if dialog.edit is None:
            dialog.picker.setCurrentIndex(7)
            QTimer.singleShot(0, dialog.confirm.click)
            return original_exec(dialog)
        if dialog.picker is not None:
            dialog.picker.setCurrentIndex(2)
        answer = next(answers)
        assert dialog.findChildren(QLineEdit) == [dialog.edit]
        if answer is None:
            QTimer.singleShot(0, lambda: dialog.reset_label.linkActivated.emit("reset"))
        else:
            dialog.edit.setText(answer)
            QTimer.singleShot(0, dialog.accept)
        return original_exec(dialog)

    monkeypatch.setattr(dialogs.PasswordDialog, "exec", execute)
    assert debug_mode.ask_password(page, gate)
    assert calls == [("session", "settings")]
    assert 86390000 < core.password_auth.remaining_ms(gui) <= 86400000
    assert dialogs.authorize(page, "tools")
    page.set_password()
    assert debug_mode.ask_password(page, gate)
    assert 1790000 < core.password_auth.remaining_ms(gui) <= 1800000
    assert access.request("btnUsb", page)
    assert passwordclient.authorize_tools()
    assert passwordclient.authorize_settings()
    assert debug_mode.ask_password(page, gate)
    page.set_password()
    assert core.password_auth.verify(gui, "New")
    assert calls == [("session", "settings")]
    assert not debug_mode.ask_password(page, gate)
    assert not gate.has_own_password() and not core.password_auth.valid(gui, "tools")
    assert calls == [("session", "settings"), ("reset", "")]
    assert debug_mode.ask_password(page, gate)
    assert calls[-1] == ("session", "settings")
    page.close()


@pytest.mark.parametrize("case", ["password", "cancel", "uac", "deny", "active"])
def test_exit_confirms_only_closing(app, tmp_path, monkeypatch, case):
    from types import SimpleNamespace
    import launcher
    from service import passwordauth, passwordclient
    from service.core import ServiceCore

    gui = SimpleNamespace(sid="user", session=2, elevated=False)
    admin = SimpleNamespace(sid="admin", session=2, elevated=True)
    core = ServiceCore(tmp_path, monitor_factory=lambda *args: None)
    auth = core.password_auth = passwordauth.PasswordAuth(
        tmp_path, crypt=lambda data, protect: data, principal=lambda c: (c.sid, c.session, 101, 42),
        clock=lambda: 100.0)
    if case in ("password", "cancel", "active"):
        ticket = auth.propose_scope(gui, "settings", 300)["ticket"]
        auth.approval(admin, ticket, approve=True)
        auth.result(gui, ticket)
        if case != "active":
            auth.create(gui, "Ab3")

    ops, prompts, warnings = [], [], []

    def request(op, **args):
        ops.append(op)
        return core.handle(gui, op, args)

    def uac(ticket):
        assert case in ("uac", "deny")
        info = core.handle(admin, "access.approval_info", {"ticket": ticket})
        assert info["kind"] == info["scope"] == "exit" and info["seconds"] == 0
        if case == "deny":
            raise passwordclient.ApprovalCancelled()
        core.handle(admin, "access.approve", {"ticket": ticket})
        assert request("access.result", ticket=ticket) == {"state": "approved"}

    def execute(dialog):
        assert case in ("password", "cancel")
        assert dialog.windowTitle() == "Закрытие программы" and dialog.confirm.text() == "Выйти"
        assert not dialog.findChildren(dialogs.QComboBox) and dialog.picker is None
        assert dialog.reset_label and not dialog.edit.text()
        assert all("администратора" not in label.text() for label in dialog.findChildren(QLabel))
        prompts.append(dialog)
        dialog.edit.setText("bad" if len(prompts) == 1 else "Ab3")
        QTimer.singleShot(0, dialog.reject if case == "cancel" else dialog.confirm.click)
        return QDialog.exec(dialog)

    monkeypatch.setattr(launcher, "CLIENT", SimpleNamespace(call=request))
    monkeypatch.setattr(passwordclient, "_request_uac", uac)
    monkeypatch.setattr(dialogs.PasswordDialog, "exec", execute)
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *args: warnings.append(args[-1]))
    monkeypatch.setattr(access, "session_started", lambda: pytest.fail("Выход открыл общий доступ"))
    assert access.request("exit") is (case in ("password", "uac", "active"))
    assert ops == ["access.status", "access.valid"] + {
        "password": ["access.verify", "access.verify"], "cancel": [], "active": [],
        "uac": ["access.propose_exit", "access.result"], "deny": ["access.propose_exit", "access.abandon"],
    }[case]
    assert warnings == (["Неверный пароль"] if case == "password" else [])
    assert all(not dialog.edit.text() for dialog in prompts)
    assert not auth.pending
    assert auth.remaining_ms(gui) == (300000 if case == "active" else 0)


def test_access_countdown_uses_elapsed_time_without_extra_requests(app, monkeypatch):
    from service import passwordclient
    import re
    calls = []
    remaining = [86400000]
    clock = [0]
    monkeypatch.setattr(access, "monotonic_ns", lambda: clock[0])
    monkeypatch.setattr(passwordclient, "call", lambda op: calls.append(op) or remaining[0])
    button = access.SessionButton()
    button.refresh()
    assert button.text() == "Завершить доступ преждевременно · 24:00:00"
    tip = button.toolTip()
    assert re.fullmatch(r"Доступ администратора до \d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}", tip)
    assert button.timer.interval() == 5000 and button.countdown.interval() == 1000
    clock[0] += 3_250_000_000
    button.countdown.timeout.emit()
    assert button.text().endswith("23:59:57") and button.countdown.interval() == 750
    assert button.toolTip() == tip and calls == ["remaining"]
    remaining[0] = 60_001
    button.refresh()
    assert button.text().endswith("00:01:01") and button.countdown.interval() == 1
    clock[0] += 1_000_000
    button.countdown.timeout.emit()
    assert button.text().endswith("00:01:00")
    remaining[0] = 500
    button.refresh()
    assert button.text().endswith("00:00:01") and not button.countdown.isActive()
    assert button.timer.interval() == 500
    remaining[0] = 0
    button.timer.timeout.emit()
    assert button.isHidden() and not button.timer.isActive()
    button.close()


@pytest.mark.parametrize("manual", [False, True])
def test_status_button_revokes_or_expires_and_hides_locked_windows(app, monkeypatch, manual):
    from service import passwordclient
    calls = []
    remaining = [86400000]

    def request(op, **kwargs):
        calls.append(op)
        if op == "remaining":
            return remaining[0]
        if op == "revoke":
            remaining[0] = 0
            return True
        assert op == "valid"
        return bool(remaining[0])

    monkeypatch.setattr(passwordclient, "call", request)
    monkeypatch.setattr(access.cfg, "get", lambda key: key in ("lock/usb", "lock/memory"))
    button = access.SessionButton()
    ended = []
    button.ended.connect(lambda: ended.append(True))
    window = QWidget()
    window.show()
    access.opened(window, "btnMemoryDeep")
    access.session_started()
    button.refresh()
    assert button.isVisible() and button.timer.isActive()
    assert access.allowed("btnUsb") and access.retained(window, "btnMemoryDeep")
    if manual:
        button.click()
    else:
        remaining[0] = 0
        button.timer.timeout.emit()
    assert not window.isVisible() and not access.allowed("btnUsb")
    assert not button.isVisible() and not button.timer.isActive() and not button.countdown.isActive()
    assert ended == [True] and calls.count("revoke") == int(manual)
    window.close()
    button.close()

@pytest.mark.parametrize("action", ["vss.restore", "trust.accept"])
@pytest.mark.parametrize("cancel", [True, False])
def test_first_protected_operation_uses_timed_uac_and_no_fallback(app, monkeypatch, action, cancel):
    from types import SimpleNamespace
    import launcher
    from service import client, passwordclient, toolclient
    events = []
    active = [False]

    def rpc(op, **args):
        if op == "access.status":
            return {"version": ACCESS_VERSION, "custom": False}
        if op == "access.valid":
            return active[0]
        if op == "access.propose":
            assert args["seconds"] == 3600
            assert args["scope"] == ("tools" if action == "vss.restore" else "settings")
            events.append("proposal")
            return {"ticket": "c" * 64}
        if op == "access.abandon":
            events.append("abandon")
            return True
        if op == "tool.start":
            events.append("start")
            return {"job": "a" * 64}
        if op == "tool.poll":
            if active[0]:
                return {"done": True, "output": "", "error": "", "result": "ok"}
            return {"done": True, "output": "", "error": "approval", "error_kind": "NeedAdmin"}
        assert op == "tool.release"
        return True

    def choose(dialog):
        assert dialog.edit is None and dialog.picker is not None
        dialog.picker.setCurrentIndex(3)
        events.append("choose")
        return QDialog.DialogCode.Accepted

    def approve(ticket):
        events.append("uac")
        if cancel:
            raise passwordclient.ApprovalCancelled()
        active[0] = True

    connection = SimpleNamespace(call=rpc, close=lambda: None)
    monkeypatch.setattr(launcher, "CLIENT", connection)
    monkeypatch.setattr(client, "connect", lambda: connection)
    monkeypatch.setattr(passwordclient, "_request_uac", approve)
    monkeypatch.setattr(toolclient, "_request_admin", lambda *a: pytest.fail("Повторный UAC"))
    monkeypatch.setattr(dialogs.PasswordDialog, "exec", choose)
    if cancel:
        with pytest.raises(PermissionError):
            toolclient.run(action, ref="e" * 64)
        assert events == ["start", "choose", "proposal", "uac", "abandon"]
    else:
        assert toolclient.run(action, ref="e" * 64) == "ok"
        assert dialogs.authorize(None, "exit")
        assert events == ["start", "choose", "proposal", "uac", "start"]


def test_locked_stop_buttons_and_tray_hint_follow_session(app, monkeypatch):
    from types import SimpleNamespace
    from PySide6.QtGui import QAction
    from PySide6.QtWidgets import QPushButton
    from mainwindow.tools import ToolsMixin
    from ui.tray import TrayIcon
    buttons = [QPushButton() for _ in range(3)]
    window = SimpleNamespace(protect_btn=buttons[0], net_btn=buttons[1],
                             dashboard=SimpleNamespace(btn_protection=buttons[2]),
                             monitor=object(), net_monitor=object())
    tray = SimpleNamespace(exit_action=QAction())
    monkeypatch.setattr(access.cfg, "get", lambda key: True)
    monkeypatch.setattr("service.passwordclient.call", lambda op, **args: op == "valid")
    for active in (False, True, False):
        if active:
            access.session_started()
        else:
            access.revoke_temporary()
        ToolsMixin._apply_off_locks(window)
        TrayIcon.set_exit_allowed(tray, access.temporary("exit"))
        assert all(btn.isEnabled() and bool(btn.toolTip()) != active for btn in buttons)
        assert (tray.exit_action.text() == "Выход") is active
