"""Запрет выхода из главного окна, трея и диалога подключения ядра."""
from unittest.mock import Mock

import pytest
from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QListWidget, QMainWindow, QPushButton, QWidget


@pytest.mark.parametrize("with_tray", [True, False])
def test_blocked_exit_on_window_close(monkeypatch, with_tray):
    import gui

    class Window(QWidget):
        closeEvent = gui.MainWindow.closeEvent
        quit_app = gui.MainWindow.quit_app

    app = QApplication.instance() or QApplication([])
    window = Window()
    window.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    window.settings = Mock()
    window.tray = Mock() if with_tray else None
    window._tray_hint_shown = window._quitting = window._session_ending = False
    request = Mock(return_value=False)
    monkeypatch.setattr(gui.access, "request", request)
    monkeypatch.setattr(gui.cfg, "get", {"general/block_exit": True}.__getitem__)
    window.show()

    # Qt направляет запрос на закрытие окна в closeEvent.
    assert not window.close()
    assert not window._quitting
    if with_tray:
        assert not window.isVisible()
        window.tray.showMessage.assert_called_once()
        request.assert_not_called()
        window.quit_app()
        request.assert_called_once_with("exit", None)
        assert not window._quitting
    else:
        assert window.isVisible()
        request.assert_called_once_with("exit", window)
    window.deleteLater()
    app.processEvents()


@pytest.fixture
def handoff(monkeypatch):
    import gui
    from ui import service_link

    class Window(QMainWindow):
        quit_app = gui.MainWindow.quit_app
        closeEvent = gui.MainWindow.closeEvent

    app = QApplication.instance() or QApplication([])
    window = Window()
    window.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    window.settings = Mock()
    window.watch_list = QListWidget(window)
    window.passive_other = ""
    window._quitting = window._session_ending = False
    window.service = window.monitor = window.net_monitor = window.tray = None
    window.decoy_watcher = window.launch_guard = window.stealer_guard = None
    window.amsi_server = window.pslog_watch = window.memwatch = None
    window.show()
    link = window._backend_link = service_link.ServiceLink(window)
    link.timer.stop()
    monkeypatch.setattr(service_link, "busy_reason", lambda _: "")
    monkeypatch.setattr(link, "_drain", lambda: setattr(link, "pending", True))
    monkeypatch.setattr(gui.cfg, "get", {"general/block_exit": True}.__getitem__)
    request = Mock(return_value=False)
    monkeypatch.setattr(gui.access, "request", request)
    link._on_probe(Mock())
    app.processEvents()
    try:
        yield link, request
    finally:
        link._enable()
        window.deleteLater()
        app.processEvents()


@pytest.mark.parametrize("action", ["close", "button", "escape"])
def test_handoff_exit_needs_authorization(handoff, action):
    link, request = handoff
    progress = link.progress
    if action == "close":
        progress.close()
    elif action == "button":
        progress.findChild(QPushButton).click()
    else:
        QTest.keyClick(progress, Qt.Key.Key_Escape)
    QApplication.processEvents()
    request.assert_called_once_with("exit", link.window)
    assert not link.window._quitting and link.pending
    assert progress.isVisible() and not progress.wasCanceled()

    request.return_value = True
    progress.findChild(QPushButton).click()
    QApplication.processEvents()
    assert request.call_count == 2 and link.window._quitting


def test_handoff_completion_does_not_request_exit(handoff):
    link, request = handoff
    link._enable()
    QApplication.processEvents()
    request.assert_not_called()
    assert not link.window._quitting and link.window.isEnabled()


def test_handoff_exit_without_restriction(handoff, monkeypatch):
    import gui
    link, request = handoff
    monkeypatch.setattr(gui.cfg, "get", {"general/block_exit": False}.__getitem__)
    link.progress.close()
    QApplication.processEvents()
    request.assert_not_called()
    assert link.window._quitting


def test_password_prompt_usable_during_handoff(handoff, monkeypatch):
    from service.passwordpolicy import ACCESS_VERSION
    from ui import passworddialogs as dialogs

    link, request = handoff
    enabled = []
    warnings = []

    class Prompt(dialogs.PasswordDialog):
        def exec(self):
            enabled.append(self.edit.isEnabled())
            QTimer.singleShot(0, self.reject)
            return super().exec()

    monkeypatch.setattr(dialogs, "PasswordDialog", Prompt)
    replies = {"valid": False, "status": {"version": ACCESS_VERSION, "custom": True, "initialized": True}}
    monkeypatch.setattr(dialogs, "call", lambda op, **kw: replies[op])
    # Неожиданное предупреждение должно провалить тест, а не блокировать offscreen.
    monkeypatch.setattr(dialogs.QMessageBox, "warning", lambda *args: warnings.append(args[2]))
    request.side_effect = lambda scope, parent: dialogs.authorize(parent, scope)
    link.progress.close()
    QApplication.processEvents()
    assert not warnings
    assert enabled == [True]
    assert link.progress.isVisible() and not link.window._quitting


def test_handoff_can_finish_during_authorization(handoff):
    link, request = handoff
    request.side_effect = lambda *_: link._enable()
    link.progress.close()
    QApplication.processEvents()
    request.assert_called_once()
    assert link.progress is None and not link.window._quitting
