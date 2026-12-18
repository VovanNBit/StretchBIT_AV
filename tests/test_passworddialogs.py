"""Qt-диалоги: fake clock вместо ожидания, без настоящих паролей/UAC/системных операций."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QWidget

from ui import access, passworddialogs as dialogs


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def test_code_dialog_has_no_cross_copy_and_seven_second_close_guard(app):
    now = [100.0]
    dialog = dialogs.RecoveryCodeDialog("Ab12-Z9-xY0-Q", clock=lambda: now[0])
    dialog.show()
    assert not dialog.windowFlags() & Qt.WindowType.WindowCloseButtonHint
    assert not dialog.ok.isEnabled() and dialog.ok.text() == "Закрыть (7)"
    dialog.accept()
    assert dialog.isVisible()
    dialog.reject()  # Esc вызывает reject: не обходит done
    assert dialog.isVisible()
    event = QCloseEvent()
    dialog.closeEvent(event)
    assert not event.isAccepted()
    next(button for button in dialog.findChildren(QPushButton)
         if button.text() == "Скопировать код").click()
    assert app.clipboard().text() == "Ab12-Z9-xY0-Q"
    now[0] += 6.9
    dialog.update_countdown()
    assert dialog.ok.text() == "Закрыть (1)" and not dialog.ok.isEnabled()
    now[0] += 0.1
    dialog.update_countdown()
    assert dialog.ok.isEnabled() and dialog.ok.text() == "Закрыть"
    dialog.ok.click()
    assert not dialog.isVisible() and dialog.result() == QDialog.DialogCode.Accepted
    assert not dialog.code and not dialog.value.text() and not dialog.timer.isActive()
    app.clipboard().clear()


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
    monkeypatch.setattr(dialogs, "call", lambda *a, **kw: {"custom": False})
    assert dialogs.authorize(None, "settings", gate=gate, reuse=False)
    assert seen == [""]


def test_change_password_uses_two_windows_checks_current_first_and_has_no_links(app, monkeypatch):
    from PySide6.QtWidgets import QLineEdit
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
        if isinstance(dialog, dialogs.PasswordDialog):
            assert len(edits) == 1
            edits[0].setText("wrong" if attempts[0] == 0 else "Current-Secret")
            attempts[0] += 1
        else:
            assert events == [("verify", "wrong"), ("verify", "Current-Secret")]
            assert len(edits) == 2
            for edit in edits:
                edit.setText("New-Secret")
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


def test_recovery_sends_code_only_and_reports_success(app, monkeypatch):
    from PySide6.QtWidgets import QLineEdit
    calls = []
    def execute(dialog):
        dialog.findChild(QLineEdit).setText("Ab12-Z9-xY0-Q")
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(QDialog, "exec", execute)
    monkeypatch.setattr(dialogs, "call", lambda op, **args: calls.append((op, args)) or {"reset": True})
    monkeypatch.setattr(dialogs.QMessageBox, "information", lambda *a: None)
    assert dialogs.recover(None)
    assert calls == [("recover", {"code": "Ab12-Z9-xY0-Q"})]


def test_open_window_retains_scope_after_expiry_but_not_after_hide(app, monkeypatch):
    granted = [True]
    monkeypatch.setattr(access, "temporary", lambda scope: granted[0])
    window = QWidget()
    window.show()
    access.opened(window, "btnUsb")
    granted[0] = False
    assert access.retained(window, "btnUsb")
    assert not access.retained(window, "btnDrivers")
    window.hide()
    window.show()
    assert not access.retained(window, "btnUsb")
    window.close()


def test_scoped_ui_request_does_not_use_tools_grant(app, monkeypatch):
    calls = []
    monkeypatch.setattr(dialogs, "call", lambda op, **args: calls.append((op, args)) or True)
    assert dialogs.authorize(None, "btnUsb")
    assert calls == [("valid", {"scope": "btnUsb"})]


def test_default_password_uses_native_approval_not_public_password(app, monkeypatch):
    calls = []
    monkeypatch.setattr(dialogs, "call", lambda op, **kw: False if op == "valid" else {"custom": False})
    monkeypatch.setattr("service.passwordclient.approve_scope", lambda scope: calls.append(scope) or True)
    monkeypatch.setattr(dialogs, "PasswordDialog", lambda *a, **kw: pytest.fail("Не вводить дефолтный пароль"))
    assert dialogs.authorize(None, "btnUsb")
    assert calls == ["btnUsb"]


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
    legacy = debug_mode.PasswordGate(tmp_path / "legacy.txt")
    legacy.set_password("Legacy-Secret")
    state = {"initialized": False, "custom": False}
    requests, approvals = [], []
    def request(op, **args):
        if op == "status":
            return dict(state)
        requests.append((op, args))
        return {"ticket": "a" * 64, "code": "Ab12-Z9-xY0-Q"}
    monkeypatch.setattr(debug_mode, "PasswordGate", lambda: legacy)
    monkeypatch.setattr(passwordclient, "call", request)
    monkeypatch.setattr(passwordclient, "approve_registration", approvals.append)
    gate = debug_mode.RemoteGate()
    with pytest.raises(PermissionError):
        gate.change("wrong", "New-Secret")
    with pytest.raises(ValueError):
        gate.change("Legacy-Secret", "Legacy-Secret")
    assert not requests and not approvals
    assert gate.change("Legacy-Secret", "New-Secret") == "Ab12-Z9-xY0-Q"
    assert requests == [("change", {"current": debug_mode.DEFAULT_HINT, "new": "New-Secret"})]
    assert approvals == ["a" * 64] and legacy.path.exists()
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
            return {"custom": True}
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
