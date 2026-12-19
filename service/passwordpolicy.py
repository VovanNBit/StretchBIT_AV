"""Общие несекретные параметры пароля программы, без зависимости от Qt."""
MIN_LEN, MAX_LEN = 3, 64
ACCESS_VERSION = 3
DURATIONS = {
    300: "5 минут", 900: "15 минут", 1800: "30 минут", 3600: "1 час",
    10800: "3 часа", 28800: "8 часов", 43200: "12 часов", 86400: "24 часа",
}


def duration(seconds):
    if type(seconds) is not int or seconds not in DURATIONS:
        raise ValueError("Недопустимый срок доступа")
    return seconds


# Только для совместимости со старым локальным форматом PasswordGate.
DEFAULT_SALT = "sbit-release"
DEFAULT_HASH = "9b501b22a1e2447f0f22bd30931c1598623a2334e6c2d4cc661ba8e0a2a42383"
DEFAULT_HINT = "1qaz2wsx3edc"
SCOPE_TITLES = {
    "settings": "Режим администратора настроек", "tools": "Защищённые операции инструментов",
    "protection": "Остановка защиты файлов", "network": "Остановка мониторинга сети",
    "exit": "Закрытие программы", "btnAutoruns": "Автозапуск",
    "btnMemoryDeep": "Память и поиск внедрений", "btnUsb": "USB-накопители",
    "btnDrivers": "Драйверы", "btnExtensions": "Расширения браузеров",
    "btnFileAnalyzer": "Анализатор файлов", "btnProcessManager": "Диспетчер процессов",
    "btnLinkCheck": "Проверка ссылок", "btnPasswordLeak": "Проверка утечек паролей",
    "btnVpn": "VPN", "btnRestorePoint": "Точки восстановления",
    "btnSfcDism": "Целостность Windows", "btnSystemChecks": "Проверка системы",
    "btnUndoJournal": "Журнал действий",
}
