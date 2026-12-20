"""Временный доступ администратора StretchBIT без изменения постоянных запретов."""
from time import monotonic_ns

from ui import settings as cfg
from PySide6.QtCore import QDateTime, QEvent, QObject, QTimer, Qt, Signal
from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

TOOL_LOCKS = {  # кнопка «Инструментов» → настройка запрета (порядок — как на странице)
    "btnAutoruns": "lock/autoruns",
    "btnMemoryDeep": "lock/memory",
    "btnUsb": "lock/usb",
    "btnDrivers": "lock/drivers",
    "btnExtensions": "lock/extensions",
    "btnFileAnalyzer": "lock/file_analyzer",
    "btnProcessManager": "lock/process_manager",
    "btnLinkCheck": "lock/link_check",
    "btnPasswordLeak": "lock/password_leak",
    "btnVpn": "lock/vpn",
    "btnRestorePoint": "lock/restore_point",
    "btnSfcDism": "lock/sfc_dism",
    "btnSystemChecks": "lock/system_checks",
    "btnUndoJournal": "lock/journal",
}
LOCKED_TIP = ('Инструмент запрещён в дополнительных настройках\n'
              '(Для доступа подтвердите пароль или запрос Windows)')
OFF_LOCKED_TIP = ('Выключение запрещено в дополнительных настройках\n'
                   '(Требуется пароль администратора или подтверждение Windows)')
_session_active = False  # Только для пропуска лишних обращений к ядру.


def session_started():
    global _session_active
    new = not _session_active
    _session_active = True
    return new


def allowed(button_id: str) -> bool:
    key = TOOL_LOCKS.get(button_id)
    return key is None or not cfg.get(key) or temporary(button_id)


def revoke_temporary():
    """При сбросе закрываем доступ даже для уже открытых окон."""
    global _session_active
    _session_active = False
    for window in QApplication.allWidgets():
        scopes = window.property("accessScopes")
        if scopes:
            window.setProperty("accessScopes", [])
            # Отдельные окна просмотра памяти могут жить вне главного окна.
            if window.isWindow() and not any(allowed(scope) for scope in scopes):
                window.hide()


def temporary(scope: str) -> bool:
    if not _session_active:
        return False
    from service.passwordclient import call
    try:
        return call("valid", scope=scope) is True
    except (OSError, ValueError, AttributeError):
        return False


def request(scope: str, parent=None) -> bool:
    from ui.passworddialogs import authorize
    return authorize(parent, scope)


class ToolAdminButton(QPushButton):
    """Резервный запуск отдельного окна, если ядро не предоставляет опись."""
    requested = Signal(str)

    def __init__(self, tool: str, scope: str):
        super().__init__("Открыть с правами администратора")
        self._tool = tool
        self._scope = scope
        self.setAutoDefault(False)
        self.setToolTip("Ядро не может предоставить список. После подтверждения Windows откроется "
                        "отдельное окно от имени администратора. Текущие результаты сохранятся.")
        self.hide()
        self.clicked.connect(self._request)

    def refresh(self, broker: bool | None = None) -> None:
        from service import elevate, toolclient
        if not elevate.wanted(self._tool):
            self.hide()
            return
        if broker is None:
            broker = toolclient.available(f"{self._tool}.list")
        self.setVisible(not broker)

    def _request(self) -> None:
        # Пока окно было открыто, ядро могло вернуться, а временный доступ — истечь.
        self.refresh()
        if self.isVisible() and allowed(self._scope):
            self.requested.emit(self._tool)


class SessionButton(QPushButton):
    """Срок задаёт ядро. Таймер лишь синхронизирует состояние окон."""
    ended = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.hide()
        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.TimerType.PreciseTimer)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.refresh)
        self.countdown = QTimer(self)
        self.countdown.setTimerType(Qt.TimerType.PreciseTimer)
        self.countdown.setSingleShot(True)
        self.countdown.timeout.connect(self._tick)
        self.clicked.connect(self.revoke)

    def refresh(self):
        from service.passwordclient import call
        try:
            remaining = call("remaining")
        except (OSError, ValueError):
            remaining = 0
        if type(remaining) is not int or remaining <= 0:
            self.finish()
            return
        end = QDateTime.currentDateTime().addMSecs(remaining)
        self._deadline_ns = monotonic_ns() + remaining * 1_000_000
        self._tick()
        self.setToolTip(f"Доступ администратора до {end.toString('dd.MM.yyyy HH:mm:ss')}")
        self.show()
        self.timer.start(min(remaining, 5000))

    def _tick(self):
        # Между сверками с ядром обновляем только надпись. После задержки
        # интерфейса берём реальный остаток, не считаем пропущенные тики.
        remaining = max(0, (self._deadline_ns - monotonic_ns() + 999_999) // 1_000_000)
        seconds = (remaining + 999) // 1000
        hours, rest = divmod(seconds, 3600)
        minutes, seconds = divmod(rest, 60)
        self.setText(f"Завершить доступ преждевременно · {hours:02}:{minutes:02}:{seconds:02}")
        self.countdown.stop()
        if remaining > 1000:
            self.countdown.start((remaining - 1) % 1000 + 1)

    def revoke(self):
        from service.passwordclient import call
        try:
            if call("revoke") is not True:
                raise OSError("Ядро не подтвердило завершение доступа")
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Доступ администратора", str(error))
            return
        self.finish()

    def finish(self):
        self.timer.stop()
        self.countdown.stop()
        self.hide()
        revoke_temporary()
        self.ended.emit()


class _WindowLifetime(QObject):
    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.Hide and not watched.isMinimized():
            watched.setProperty("accessScopes", [])
        return False


def opened(window, scope):
    """Окна с ограничениями нужно скрыть и при истечении общего срока."""
    if isinstance(window, QObject):
        if not hasattr(window, "_access_lifetime"):
            window._access_lifetime = _WindowLifetime(window)
            window.installEventFilter(window._access_lifetime)
        scopes = set(window.property("accessScopes") or [])
        scopes.add(scope)
        window.setProperty("accessScopes", sorted(scopes))


def retained(window, scope):
    return (isinstance(window, QObject) and window.isVisible()
            and scope in (window.property("accessScopes") or []) and temporary(scope))


def protection_locked() -> bool:
    """Нельзя выключить защиту файлов."""
    return bool(cfg.get("lock/protection"))


def network_locked() -> bool:
    """Нельзя выключить мониторинг сети."""
    return bool(cfg.get("lock/network"))
