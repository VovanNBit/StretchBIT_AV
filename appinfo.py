import sys

_distribution = getattr(sys, "_stretchbit_distribution", {})
APP_NAME = "StretchBIT"
SHORT_NAME = "SBIT"
VERSION = "2.0.0-rc.5"
YEAR = 2026
AUTHOR = "VovanNBit"
ORGANIZATION = ""
PUBLISHER = _distribution.get("publisher", "")
REPO_URL = _distribution.get("repository", "")
FEEDS_REPO = _distribution.get("feeds_repository", "")
FEEDS_PUBLIC_KEY = _distribution.get("feeds_public_key", "")
# У зеркала свой адрес и ключ. Не смешиваем их с настройками другого издателя.
if not FEEDS_REPO and not FEEDS_PUBLIC_KEY:
    FEEDS_REPO = "https://github.com/VovanNBit/StretchBIT_AV"
    FEEDS_PUBLIC_KEY = "621731fd27c061f818b84574bdd8f2ca833d44d57f15af9658b39b8b19ec5c7a"
SUPPORT_URL = _distribution.get("support_url", "")
RELEASES_URL = REPO_URL + "/releases" if REPO_URL else ""
THESIS = _distribution.get("project_note", "")
REPORTS_URL = _distribution.get("reports_url", "")
REPORTS_PUBLIC_KEY = _distribution.get("reports_public_key", "")
ARCHIVE_PUBLIC_KEY = _distribution.get("archive_public_key", "")
REPORTS_HOST = REPORTS_URL.split("/")[2] if REPORTS_URL else ""
CUSTOM_LEGAL = _distribution.get("custom_legal", False)
RESTRICT_SELF_DECOMPILE = _distribution.get("restrict_self_decompile") is True

DESCRIPTION = (
    "Учебная программа-«мультитул» для обнаружения вредоносного ПО и защиты компьютера. "
    "Файлы проверяются несколькими слоями: хэши, правила YARA, эвристика исполняемых файлов "
    "PE и цифровая подпись; найденное изолируется в карантине и возвращается одним щелчком."
)

FEATURES = [  # «О программе»: что умеет программа
    "Защита в реальном времени: новые и изменённые файлы в папках пользователя и системы",
    "Сканирование файлов и папок, полная проверка дисков",
    "Мониторинг сети: адреса командных серверов, опасные домены, маячки ботов",
    "Проверка памяти процессов и диспетчер процессов",
    "Защита флешек от вируса-ярлыка и ловушки для шифровальщиков",
    "Автозапуск, проверка и восстановление системы, журнал с отменой действий",
]

COMPONENTS = (
    "Python 3.12, интерфейс на PySide6 (Qt 6). Нативный модуль на C++ (pybind11): энтропия, "
    "разбор PE, чтение памяти процессов.<br><br>"
    "<b>Библиотеки:</b> yara-python, pefile, capstone, psutil, watchdog."
)

DISCLAIMER = (
    "Программа создана в учебных целях и не заменяет полноценный антивирус. Проверка "
    "выполняется после появления файла, а не до его открытия (перехват на уровне ядра "
    "требует драйвера и выходит за рамки проекта)."
)
