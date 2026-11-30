from dataclasses import dataclass

from PySide6.QtGui import QColor


@dataclass(frozen=True)
class Category:
    id: str
    title: str
    rgb: tuple[int, int, int]
    description: str


# Порядок = приоритет: цвет получает первое совпадение сверху.
# Разные тона и светлота: не разделяем категории едва заметными оттенками.
CATEGORIES = [
    Category("yara", "Найдено в памяти (YARA)", (229, 57, 53),
             "В памяти процесса сработало правило YARA. Высший приоритет."),
    Category("masq", "Маскировка под системный процесс", (112, 0, 32),
             "Имя как у системного процесса (svchost.exe, lsass.exe и т.п.), но файл лежит "
             "не в System32 и не в SysWOW64. Приём вредоносных программ."),
    Category("untrusted", "Недействительная подпись", (255, 150, 50),
             "Подпись есть, но недействительна: файл изменён или издатель не доверенный."),
    Category("packed", "Упакованный или зашифрованный", (162, 55, 195),
             "Эвристика PE: высокая энтропия кода, секции упаковщиков, почти нет импортов."),
    Category("suspended", "Приостановлен", (128, 128, 128),
             "Все потоки процесса приостановлены."),
    Category("service", "Службы Windows", (0, 170, 155),
             "Процесс размещает одну или несколько служб (например, svchost.exe)."),
    Category("system", "Системные процессы", (45, 105, 200),
             "Работают от системных учётных записей (SYSTEM, LOCAL SERVICE, "
             "NETWORK SERVICE и т.п.) либо относятся к ядру Windows."),
    Category("elevated", "Повышенные права", (174, 113, 0),
             "Процесс запущен с правами администратора (повышенный токен)."),
    Category("dotnet", "Программы .NET", (105, 195, 65),
             "Управляемый код .NET (таблица импорта содержит mscoree)."),
    Category("wow64", "32-разрядные программы", (195, 175, 255),
             "32-битный процесс на 64-битной Windows (WOW64)."),
    Category("own", "Ваши процессы", (255, 240, 160),
             "Запущены от вашей учётной записи."),
    Category("unknown", "Запуск не определён", (135, 235, 200),
             "Не хватает данных для определения способа запуска. Светло-мятный фон вместо "
             "фона темы, если нет категории выше. Не означает ни угрозу, ни доверие."),
]

BY_ID = {c.id: c for c in CATEGORIES}


def classify(p, mem_match: bool) -> str | None:
    flags = {
        "yara": mem_match,
        "masq": p.masq,
        "untrusted": p.sig_status in ("invalid", "revoked"),
        "packed": p.packed,
        "suspended": p.status == "stopped",
        "service": p.service,
        "system": p.sys_account or p.core,
        "elevated": p.elevated is True,
        "dotnet": p.dotnet,
        "wow64": p.wow64,
        "own": p.own,
        "unknown": getattr(p, "origin", None) == "unknown",
    }
    for category in CATEGORIES:
        if flags.get(category.id):
            return category.id
    return None


def text_color(rgb: tuple[int, int, int]) -> QColor:
    """Выбирает больший WCAG-контраст с фоном, учитывая нелинейность sRGB."""
    def linear(value):
        channel = value / 255
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
    r, g, b = (linear(value) for value in rgb)
    luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
    black = (luminance + 0.05) / 0.05
    white = 1.05 / (luminance + 0.05)
    return QColor("white") if white > black else QColor("black")
