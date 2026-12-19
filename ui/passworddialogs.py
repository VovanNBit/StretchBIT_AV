"""Ввод пароля и сброс через Windows. Рабочие потоки запрашивают ввод через GUI."""
from contextlib import contextmanager
import threading

from PySide6.QtCore import QObject, QPointF, QThread, Qt, Signal, Slot
from PySide6.QtGui import QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QVBoxLayout,
)

from service.passwordclient import ApprovalCancelled, call
from service.passwordpolicy import ACCESS_VERSION, DURATIONS, MAX_LEN, MIN_LEN, SCOPE_TITLES


@contextmanager
def secret_form(dialog):
    """Очищаем форму и при отмене, и при исключении в обработчике."""
    try:
        yield
    finally:
        for field in dialog.findChildren(QLineEdit):
            field.clear()
        dialog.deleteLater()


class PasswordEdit(QLineEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMaxLength(MAX_LEN)
        self.setMinimumWidth(340)
        self.visibility = self.addAction(QIcon(), QLineEdit.ActionPosition.TrailingPosition)
        self.visibility.setCheckable(True)
        self.visibility.toggled.connect(self._show_password)
        self._show_password(False)

    def _show_password(self, visible):
        self.setEchoMode(self.EchoMode.Normal if visible else self.EchoMode.Password)
        label = "Скрыть пароль" if visible else "Показать пароль"
        self.visibility.setText(label)
        self.visibility.setToolTip(label)
        pixmap = QPixmap(44, 44)
        pixmap.setDevicePixelRatio(2)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(self.palette().color(QPalette.ColorRole.Text), 1.7))
        eye = QPainterPath(QPointF(2, 11))
        eye.quadTo(11, -1, 20, 11)
        eye.quadTo(11, 23, 2, 11)
        painter.drawPath(eye)
        painter.drawEllipse(QPointF(11, 11), 3, 3)
        if visible:
            painter.drawLine(3, 3, 19, 19)
        painter.end()
        self.visibility.setIcon(QIcon(pixmap))

    def clear(self):
        self.visibility.setChecked(False)
        self.setText("")  # Сбрасывает и историю отмены ввода.


class DurationPicker(QComboBox):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(34)
        self.setAccessibleName("Срок доступа")
        for seconds, label in DURATIONS.items():
            self.addItem(label, seconds)


class PasswordDialog(QDialog):
    def __init__(self, parent=None, *, title="Пароль администратора", new=False, recovery=True,
                 timed=False, uac=False, migration=False, closing=False):
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QVBoxLayout(self)
        self.edit = None
        self.reset_label = None
        self.picker = None
        if timed or closing:
            padding = 12 if uac else 18
            layout.setContentsMargins(20, padding, 20, padding)
            layout.setSpacing(6 if uac else 8)
            heading = QLabel("Выйти из StretchBIT?" if closing else "Доступ администратора")
            font = heading.font()
            font.setPointSizeF(14)
            font.setBold(True)
            heading.setFont(font)
            layout.addWidget(heading)
            self.setMinimumWidth(440)
        if timed:
            note = QLabel("Все функции администратора станут доступны после UAC."
                          if uac else "Откроются все функции администратора StretchBIT.")
            note.setWordWrap(True)
            note.setMinimumWidth(400)
            layout.addWidget(note)
            layout.addSpacing(3 if uac else 6)
            self.picker = DurationPicker(self)
            label = QLabel("Срок доступа")
            label.setBuddy(self.picker)
            if uac:
                row = QHBoxLayout()
                row.setSpacing(16)
                row.addWidget(label)
                row.addWidget(self.picker, 1)
                layout.addLayout(row)
            else:
                layout.addWidget(label)
                layout.addWidget(self.picker)
                layout.addSpacing(4)
        if not uac:
            if closing:
                prompt = "Для выхода введите пароль программы."
            elif new:
                prompt = f"Введите новый пароль от {MIN_LEN} до {MAX_LEN} символов. Регистр учитывается."
            else:
                prompt = "Пароль программы" if timed else "Введите текущий пароль администратора программы."
            layout.addWidget(QLabel(prompt))
            self.edit = PasswordEdit(self)
            if timed or closing:
                self.edit.setMinimumHeight(32)
                self.edit.setFocus()
            self.rejected.connect(self.edit.clear)
            layout.addWidget(self.edit)
            if recovery and not new:
                color = self.palette().color(QPalette.ColorRole.Link).name()
                label = QLabel(f'<a href="reset" style="color:{color};">Не помните пароль</a>', self)
                label.setTextFormat(Qt.TextFormat.RichText)
                label.setOpenExternalLinks(False)
                label.setToolTip("Снять пароль через подтверждение администратора Windows (UAC)")
                label.linkActivated.connect(self._reset)
                layout.addWidget(label)
                self.reset_label = label
        self.rejected.connect(self.deleteLater)
        if migration:
            note = QLabel("После «Разрешить» появится запрос Windows (UAC).")
            note.setWordWrap(True)
            layout.addWidget(note)
        if timed or closing:
            layout.addSpacing(3 if uac else 8)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        cancel = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel.setText("Отмена")
        self.confirm = buttons.button(QDialogButtonBox.StandardButton.Ok)
        if closing:
            self.confirm.setText("Выйти")
        else:
            self.confirm.setText("Разрешить" if timed else "Сохранить" if new else "Подтвердить")
        if timed or closing:
            self.confirm.setDefault(True)
            self.confirm.setMinimumSize(114, 32)
            self.confirm.setStyleSheet(
                "QPushButton { background: palette(highlight); color: palette(highlighted-text);"
                " border-radius: 5px; padding: 3px 12px; font-weight: 600; }"
                "QPushButton:hover { border: 1px solid palette(link); }"
                "QPushButton:pressed { background: palette(mid); color: palette(text); }")
            cancel.setMinimumSize(92, 32)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _reset(self):
        self.edit.clear()
        if recover(self):
            self.reject()  # Сброс не даёт разрешения на исходную операцию.


def recover(parent):
    from service.passwordclient import reset_password
    from ui import access
    try:
        reset_password()
    except ApprovalCancelled:
        return False
    except (OSError, ValueError) as error:
        QMessageBox.warning(parent, "Сброс пароля", str(error))
        return False
    access.revoke_temporary()
    if _bridge is not None:
        _bridge.password_reset.emit()
    return True


def authorize(parent, scope, *, gate=None, reuse=True):
    from service.passwordclient import approve_exit, approve_scope
    from ui import access
    try:
        if scope not in SCOPE_TITLES:
            raise ValueError("Неизвестная функция")
        state = call("status")
        if state.get("version") != ACCESS_VERSION:
            raise OSError("Для временного доступа обновите системное ядро StretchBIT")
        closing = scope == "exit"
        if reuse and call("valid", scope=scope) is True:
            if not closing and access.session_started() and _bridge is not None:
                _bridge.session_started.emit()
            return True
        migration = (not state["custom"] and scope == "settings" and gate is not None
                     and gate.legacy() is not None)
        uac = not state["custom"] and not migration
        if closing and uac:
            return approve_exit()
        dialog = PasswordDialog(parent, title=SCOPE_TITLES[scope], timed=not closing,
                                uac=uac, migration=migration, closing=closing)
        with secret_form(dialog):
            while dialog.exec() == QDialog.DialogCode.Accepted:
                seconds = dialog.picker.currentData() if dialog.picker is not None else None
                if uac:
                    authorized = approve_scope(scope, seconds)
                else:
                    typed = dialog.edit.text()
                    dialog.edit.clear()
                    try:
                        if closing:
                            return call("verify", password=typed) is True
                        if gate is not None:
                            authorized = gate.check(typed, scope=scope, seconds=seconds)
                        else:
                            authorized = call("unlock", password=typed, scope=scope, seconds=seconds)["authorized"]
                    except ApprovalCancelled:
                        return False
                    except PermissionError as error:
                        QMessageBox.warning(dialog, "Пароль", str(error))
                        continue
                    finally:
                        typed = ""
                if authorized is not True:
                    return False
                access.session_started()
                if _bridge is not None:
                    _bridge.session_started.emit()
                return True
    except ApprovalCancelled:
        return False
    except (OSError, ValueError) as error:
        title = SCOPE_TITLES["exit"] if scope == "exit" else "Доступ администратора"
        QMessageBox.warning(parent, title, str(error))
    return False


class PasswordBridge(QObject):
    requested = Signal(object)
    password_reset = Signal()
    session_started = Signal()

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
    return _bridge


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
