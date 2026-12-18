"""Единые диалоги пароля/восстановления; worker запрашивает UI только через GUI-поток."""
from contextlib import contextmanager
import math
import threading
import time

from PySide6.QtCore import QObject, QThread, QTimer, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QApplication, QDialog, QDialogButtonBox, QLabel, QLineEdit, QMessageBox,
    QPushButton, QVBoxLayout,
)

from service.passwordclient import call


def reset_link(parent, layout):
    label = QLabel('<a href="reset" style="color:#2786e8;">Не помните пароль</a>', parent)
    label.setTextFormat(Qt.TextFormat.RichText)
    label.setOpenExternalLinks(False)
    label.linkActivated.connect(lambda _url: recover(parent))
    layout.addWidget(label)
    return label


@contextmanager
def secret_form(dialog):
    """Форма живёт до конца всех попыток ввода, в том числе при отмене и ошибке."""
    try:
        yield
    finally:
        for field in dialog.findChildren(QLineEdit):
            field.clear()
        dialog.deleteLater()


class PasswordDialog(QDialog):
    def __init__(self, parent=None, *, title="Пароль администратора", default=False, recovery=True):
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Введите текущий пароль администратора программы:"))
        self.edit = QLineEdit()
        self.rejected.connect(self.edit.clear)
        self.rejected.connect(self.deleteLater)
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setMaxLength(64)
        self.edit.setMinimumWidth(340)
        if default:
            from service.passwordpolicy import DEFAULT_HINT
            self.edit.setPlaceholderText(f"Подсказка: {DEFAULT_HINT}")
        layout.addWidget(self.edit)
        self.reset_label = reset_link(self, layout) if recovery else None
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def recover(parent):
    dialog = QDialog(parent)
    dialog.setWindowTitle("Сброс пароля по одноразовому коду")
    layout = QVBoxLayout(dialog)
    label = QLabel("Введите сохранённый код восстановления.\n"
                   "Пароль вернётся к значению по умолчанию; код будет погашен,\n"
                   "а временные разрешения — отозваны.")
    layout.addWidget(label)
    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.EchoMode.Password)
    edit.setMaxLength(13)
    edit.setPlaceholderText("XXXX-XX-XXX-X")
    layout.addWidget(edit)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                               QDialogButtonBox.StandardButton.Cancel)
    buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Сбросить пароль")
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    with secret_form(dialog):
        while dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                call("recover", code=edit.text())
            except (OSError, ValueError) as error:
                edit.clear()
                QMessageBox.warning(dialog, "Сброс пароля", str(error))
                continue
            edit.clear()
            from service.passwordpolicy import DEFAULT_HINT
            QMessageBox.information(parent, "Сброс пароля",
                                    f"Возвращён пароль по умолчанию: {DEFAULT_HINT}.\n"
                                    "Одноразовый код погашен.")
            return True
    return False


class RecoveryCodeDialog(QDialog):
    """Закрытие, Esc, Alt+F4 и accept блокируются до реальных 7 секунд."""
    def __init__(self, code, parent=None, *, clock=time.monotonic):
        super().__init__(parent)
        self.setWindowTitle("Сохраните одноразовый код восстановления")
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.CustomizeWindowHint |
                            Qt.WindowType.WindowTitleHint)
        self.clock, self.deadline = clock, clock() + 7
        self.code = code
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Сохраните код в безопасном месте. Он показывается только сейчас.\n"
                                "Код позволяет сбросить пароль и используется один раз."))
        self.value = QLineEdit(code)
        self.value.setReadOnly(True)
        self.value.setMinimumWidth(360)
        layout.addWidget(self.value)
        copy = QPushButton("Скопировать код")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(self.code))
        layout.addWidget(copy)
        self.ok = QPushButton()
        self.ok.clicked.connect(self.accept)
        layout.addWidget(self.ok)
        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.update_countdown)
        self.timer.start()
        self.update_countdown()

    def update_countdown(self):
        remaining = max(0, math.ceil(self.deadline - self.clock()))
        self.ok.setEnabled(remaining == 0)
        self.ok.setText(f"Закрыть ({remaining})" if remaining else "Закрыть")
        if remaining == 0:
            self.timer.stop()

    def done(self, result):
        if self.clock() >= self.deadline:
            self.timer.stop()
            self.code = ""
            self.value.clear()
            super().done(result)
            self.deleteLater()

    def closeEvent(self, event):
        if self.clock() < self.deadline:
            event.ignore()
        else:
            super().closeEvent(event)


def authorize(parent, scope, *, gate=None, reuse=True):
    try:
        if reuse and call("valid", scope=scope):
            return True
        state = call("status")
        legacy_settings = scope == "settings" and gate is not None and \
            hasattr(gate, "legacy") and gate.legacy() is not None
        if not state["custom"] and not legacy_settings:
            from service.passwordclient import approve_scope
            return approve_scope(scope)
        from service.passwordpolicy import SCOPE_TITLES
        default = gate.has_default() if legacy_settings else not state["custom"]
        dialog = PasswordDialog(parent, title=SCOPE_TITLES[scope], default=default)
        with secret_form(dialog):
            while dialog.exec() == QDialog.DialogCode.Accepted:
                typed = dialog.edit.text()
                dialog.edit.clear()
                try:
                    if gate is not None:
                        return gate.check(typed, scope=scope)
                    return bool(call("unlock", password=typed, scope=scope)["authorized"])
                except (OSError, ValueError) as error:
                    QMessageBox.warning(dialog, "Пароль", str(error))
                finally:
                    typed = ""
    except (OSError, ValueError) as error:
        QMessageBox.warning(parent, "Пароль", str(error))
    return False


class PasswordBridge(QObject):
    requested = Signal(object)

    def __init__(self):
        super().__init__()
        self.requested.connect(self.perform, Qt.ConnectionType.QueuedConnection)

    @Slot(object)
    def perform(self, task):
        if task["cancelled"]:
            return
        try:
            task["result"] = authorize(QApplication.activeWindow(), task["scope"])
        finally:
            task["event"].set()


_bridge = None


def install_bridge():
    global _bridge
    app = QApplication.instance()
    if app is not None and _bridge is None:
        if QThread.currentThread() != app.thread():
            raise RuntimeError("Мост пароля должен создаваться в GUI-потоке")
        _bridge = PasswordBridge()


def request_authorization(scope):
    if call("valid", scope=scope):
        return True
    app = QApplication.instance()
    if app is None:
        raise PermissionError("Нет окна для ввода пароля")
    if QThread.currentThread() == app.thread():
        return authorize(QApplication.activeWindow(), scope)
    if _bridge is None:
        raise PermissionError("Мост пароля не готов")
    task = {"scope": scope, "event": threading.Event(), "result": False, "cancelled": False}
    _bridge.requested.emit(task)
    if not task["event"].wait(600):
        task["cancelled"] = True
        raise PermissionError("Истекло ожидание ввода пароля")
    return task["result"]
