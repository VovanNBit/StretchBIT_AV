"""Запреты настроек и точечная разблокировка через пароль ядра, без изменения настроек."""
from ui import settings as cfg
from PySide6.QtCore import QEvent, QObject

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
              '(Открыть на 5 минут можно по паролю администратора)')
OFF_LOCKED_TIP = ('Выключение запрещено в дополнительных настройках\n'
                   '(Снять запрет можно только с паролем администратора)')
_requested_scopes: set[str] = set()  # Только оптимизация запросов, не удостоверение доступа.


def allowed(button_id: str) -> bool:
    key = TOOL_LOCKS.get(button_id)
    return key is None or not cfg.get(key) or temporary(button_id)


def temporary(scope: str) -> bool:
    if scope not in _requested_scopes:
        return False
    from service.passwordclient import call
    try:
        valid = call("valid", scope=scope) is True
        if not valid:
            _requested_scopes.discard(scope)
        return valid
    except (OSError, ValueError, AttributeError):
        _requested_scopes.discard(scope)
        return False


def request(scope: str, parent=None) -> bool:
    from ui.passworddialogs import authorize
    valid = authorize(parent, scope)
    if valid:
        _requested_scopes.add(scope)
    return valid


class _WindowLifetime(QObject):
    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.Hide and not watched.isMinimized():
            watched.setProperty("accessScopes", [])
        return False


def opened(window, scope):
    """Окно, открытое по разрешению, сохраняет его до закрытия/скрытия окна."""
    if isinstance(window, QObject):
        if not hasattr(window, "_access_lifetime"):
            window._access_lifetime = _WindowLifetime(window)
            window.installEventFilter(window._access_lifetime)
        scopes = set(window.property("accessScopes") or [])
        scopes.add(scope)
        window.setProperty("accessScopes", sorted(scopes))


def retained(window, scope):
    return isinstance(window, QObject) and window.isVisible() and scope in (
        window.property("accessScopes") or [])


def protection_locked() -> bool:
    """Нельзя выключить защиту файлов."""
    return bool(cfg.get("lock/protection"))


def network_locked() -> bool:
    """Нельзя выключить мониторинг сети."""
    return bool(cfg.get("lock/network"))
