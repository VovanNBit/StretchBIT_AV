"""Общие несекретные параметры пароля программы, без зависимости от Qt."""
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
