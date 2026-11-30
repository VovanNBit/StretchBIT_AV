"""Соединение пользовательского GUI с ограниченным брокером системных операций.

Окна живут в исходном GUI, используют его настройки и его токен.
Ни ручной запуск, ни автозапуск не создают интерактивных SYSTEM-процессов.
"""
CLIENT = None


def arguments(request: dict) -> list[str]:
    """Не принимать exe, командную строку, путь конфигурации, SID или номер сеанса от GUI."""
    from service.elevate import CAPABILITIES, tool_arguments
    if set(request) - {"tool", "tab", "allowed", "action"}:
        raise ValueError("Неизвестные параметры launcher")
    tool, tab = request.get("tool"), request.get("tab", 0)
    allowed = request.get("allowed", [])
    if type(tab) is not int or not 0 <= tab <= 2:
        raise ValueError("Неизвестная вкладка")
    if not isinstance(allowed, list) or len(allowed) > len(CAPABILITIES) or \
            any(not isinstance(item, str) for item in allowed):
        raise ValueError("Неверные разрешения инструмента")
    if any(item not in CAPABILITIES for item in allowed):
        raise ValueError("Неизвестное разрешение инструмента")
    allowed = [item for item in CAPABILITIES if item in allowed]
    if not isinstance(tool, str):
        raise ValueError("Не указан инструмент")
    if request.get("action") is not None and not isinstance(request["action"], str):
        raise ValueError("Неверное действие")
    if tool != "recovery" and tab != 0:
        raise ValueError("У инструмента нет вкладок восстановления")
    return tool_arguments(tool, tab, allowed=allowed, action=request.get("action"))


class Coordinator:
    def __init__(self, spawn=None):
        self.spawn = spawn or self._spawn

    @staticmethod
    def _spawn(client, args: list[str]) -> int:
        raise PermissionError("Интерактивные SYSTEM-инструменты больше не поддерживаются")

    def open(self, client, request: dict, permitted: bool) -> dict:
        raise PermissionError("Интерактивные SYSTEM-инструменты больше не поддерживаются")


def configure(client) -> None:
    global CLIENT
    CLIENT = client


def try_open(tool: str, tab: int = 0, *, allowed=(), action=None) -> bool:
    """Совместимость: окно всегда открывает/переиспользует исходный GUI."""
    return False


def machine_tool(argv: list[str]) -> int:
    """Старую роль закрыть даже для SYSTEM; токен не передаётся интерактивному GUI."""
    return 5
