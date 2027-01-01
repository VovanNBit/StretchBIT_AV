"""Единая интерпретация YARA для файлов, AMSI, архивов и памяти.

Совпадение строки — не разрешение на изоляцию. Очередь (strong/weak/confirm)
отдельна от типа находки (threat/check/tool). Метаданные сохраняются до оценки;
отсутствие PE-контекста понижает известные файловые правила, но не скрывает их.
"""
import ast
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

STRONG, WEAK, CONFIRM = "strong", "weak", "confirm"
THREAT, CHECK, TOOL = "threat", "check", "tool"
WEAK_SCORE = 70
POLICY_VERSION = "2"
WEAK_RE = re.compile(r"pua|hktl|hacktool|susp|riskware|generic|grayware|potentially", re.I)
TOOL_RE = re.compile(r"pua|hktl|hacktool|riskware|grayware|attacksimulation|"
                     r"(^|[\s_.-])tool($|[\s_.-])", re.I)
HUNTING_RE = re.compile(r"hunting|(^|_)hunt(_|$)", re.I)
TOOL_NAMES = {
    "Gmer",  # легальная диагностическая утилита, metadata category=MALWARE
    "Multi_Trojan_Mythic_4beb7e17",  # идентификация протокола red-team инструмента
}
# Только просмотренные правила. Не угадываем формат по имени или расширению файла.
# Никакой общей привилегии для .yar, .txt, .exe и т. п.
FILE_FORMATS = {
    "Adfind": "pe", "Gmer": "pe", "CreateMiniDump": "pe",
    "Windows_Trojan_Jupyter_56152e31": "pe", "APT_MAL_Win_BlueLight_B": "pe",
    "Extract_MachineKey_SharePoint": "pe", "MAL_BR_Report_TheDao": "pe",
    "Responder": "python", "EXPL_Shitrix_Exploit_Code_Jan20_1": "citrix_payload",
    "PowerShell_Case_Anomaly": "powershell",
    "Generic_Phishing_PDF": "pdf", "oAuth_Phishing_PDF": "pdf", "RoyalRoad_RTF": "rtf",
}
HEAD_LIMIT = 1024 * 1024


@dataclass
class RuleMatch:
    """Без найденных строк/дампов: достаточно для оценки и безопасной сериализации."""
    rule: str
    namespace: str = ""
    meta: dict = field(default_factory=dict)
    context_note: str = ""
    shortcut_signal: str = ""


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if 0 <= number <= 100 else None


def is_tool(match) -> bool:
    meta = getattr(match, "meta", None) or {}
    text = " ".join(str(x) for x in (
        match.rule, meta.get("category", ""), meta.get("malware_type", ""),
        meta.get("threat_name", "")))
    return match.rule in TOOL_NAMES or bool(TOOL_RE.search(text))


def weak_match(match) -> bool:
    """Низкий приоритет — без автодействия; это не утверждение о ложности правила."""
    meta = getattr(match, "meta", None) or {}
    score = _number(meta.get("score"))
    if score is not None and score < WEAK_SCORE:
        return True
    # У Elastic severity — приоритет, не confidence. Низкий приоритет не даёт
    # самостоятельного разрешения на карантин; правила остаются видимыми.
    elastic = "elastic" in str(meta.get("author", "")).lower() or \
        str(meta.get("source", "")).lower() == "elastic"
    severity = _number(meta.get("severity"))
    if elastic and severity is not None and severity < 70:
        return True
    text = " ".join(str(x) for x in (
        match.rule, getattr(match, "namespace", ""), meta.get("category", ""),
        meta.get("malware_type", ""), meta.get("threat_name", "")))
    return is_tool(match) or bool(WEAK_RE.search(text))


def rule_tier(match) -> str:
    from scanner import overrides
    if informational(match) or overrides.rule_confirm(match.rule):
        return CONFIRM
    return WEAK if weak_match(match) else STRONG


def match_kind(match) -> str:
    if rule_tier(match) == STRONG:
        return THREAT
    if getattr(match, "context_note", ""):
        return CHECK
    return TOOL if is_tool(match) else CHECK


def matches_kind(matches) -> str:
    kinds = {match_kind(m) for m in matches}
    if THREAT in kinds:
        return THREAT
    return TOOL if kinds == {TOOL} else CHECK


def informational(match) -> bool:
    category = str((getattr(match, "meta", None) or {}).get("category", ""))
    return bool(getattr(match, "context_note", "") or category.upper() == "INFO"
                or HUNTING_RE.search(f"{match.rule} {category}"))


def _positions(match):
    # Не сохраняем содержимое совпадений. Две копии одного признака в разных
    # наборах правил часто имеют разные имена, но совпадают в тех же местах.
    positions = set()
    for string in getattr(match, "strings", ()):
        for instance in getattr(string, "instances", ()):
            positions.add(instance.offset)
            if len(positions) >= 32:
                return positions
    return positions


def file_review(matches) -> str:
    """Независимые признаки одного файла. Сильные правила проверяет вызывающий код."""
    if not matches:
        return ""
    names, ids = set(), set()
    previous = []
    for match in matches:
        if informational(match):
            continue
        if getattr(match, "shortcut_signal", ""):
            return match.shortcut_signal
        name = match.rule.casefold()
        identity = str((getattr(match, "meta", None) or {}).get("id") or "").casefold()
        if name in names or (identity and identity in ids):
            continue
        names.add(name)
        if identity:
            ids.add(identity)
        positions = _positions(match)
        # Общий заголовок допустим, если у обоих правил есть и отдельные признаки.
        if any(not old or not positions or (old - positions and positions - old) for old in previous):
            return "совпали разные признаки YARA"
        if positions not in previous:
            previous.append(positions)
    # Не записываем путь, содержимое и совпавшие строки файла.
    logger = logging.getLogger("sbit.yara")
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("Совпадения без самостоятельного вердикта (%d): %s",
                     len(matches), ", ".join(m.rule[:128] for m in matches[:5]))
    return ""


def _pe(data: bytes) -> bool:
    """Структурный PE, не только приписанные MZ. Проверка не выполняет файл."""
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[60:64], "little")
    if not 64 <= offset <= len(data) - 26 or data[offset:offset + 4] != b"PE\0\0":
        return False
    sections = int.from_bytes(data[offset + 6:offset + 8], "little")
    optional = int.from_bytes(data[offset + 20:offset + 22], "little")
    magic = int.from_bytes(data[offset + 24:offset + 26], "little")
    if not 0 < sections <= 96 or optional < 96:
        return False
    return (magic in (0x10b, 0x20b)
            and offset + 24 + optional + sections * 40 <= len(data))


def format_matches(expected: str, data: bytes) -> bool:
    if expected == "pe":
        return _pe(data)
    if expected == "python":
        try:
            tree = ast.parse(data.decode("utf-8-sig"))
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            return False
        # Одна строка или docstring не являются исходным кодом инструмента.
        return any(isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef))
                   for node in tree.body)
    if expected == "powershell":
        return bool(re.search(
            rb"(?mi)^\s*(?:&\s*)?powershell(?:\.exe)?\s+[-/]|"
            rb"^\s*(?:param\s*\(|function\s+\w+\s*\{|\$\w+\s*=)", data))
    if expected == "pdf":
        # Заголовок документа, не просто четыре байта %PDF из текста правила.
        return bool(re.match(rb"%PDF-[12]\.[0-9][\r\n]", data))
    if expected == "rtf":
        return bool(re.match(rb"\{\\rtf[0-9]+(?:\\|[\s{])", data))
    if expected == "citrix_payload":
        # Не просто путь из статьи: Perl-код или реальный HTTP-запрос с шаблоном.
        return bool(re.search(rb"(?m)^\s*(?:#!/[^\r\n]*perl|use\s+strict\s*;|"
                              rb"my\s+\(\$citrixmd,\s*%FORM\))", data)
                    or (re.match(rb"(?:GET|POST)\s+\S+\s+HTTP/1\.[01]\r?\n", data)
                        and b"template.new(" in data))
    return False


_SHORTCUT_COMMAND = "Methodology_Suspicious_Shortcut_LOLcommand"
_SHORTCUT_FIELDS = re.compile(rb"(?im)^[ \t]*(URL|BaseURL|IconFile)[ \t]*=[ \t]*([^\r\n]*)")
_WEB_TARGET = re.compile(rb"https?://[a-z0-9.-]+(?::[0-9]+)?(?:/[^\s\\]*)?", re.I)
_COMMAND_TARGET = re.compile(
    rb'(?i)^(?:file:/*)?["\x27]?(?:[a-z]:[\\/](?:[^\\/\r\n]+[\\/])*)?'
    rb'(?:powershell|cmd|certutil|mshta|wscript|cscript|rundll32|wmic|regsvr32|msbuild)'
    rb'(?:\.exe)?(?:["\x27]|\s|:|$)')


def _shortcut_context(match, head):
    # Только конкретное правило и текст InternetShortcut. Ничего не открываем по URL.
    if not head.lstrip().lower().startswith(b"[internetshortcut]"):
        return match
    fields = [(k.lower(), v.strip()) for k, v in _SHORTCUT_FIELDS.findall(head)]
    note = signal = ""
    if any(_COMMAND_TARGET.match(value) for _, value in fields):
        signal = "в поле ярлыка указана команда"
    elif len(fields) == 1 and fields[0][0] == b"url" and _WEB_TARGET.fullmatch(fields[0][1]):
        note = "Совпадение внутри веб-адреса ярлыка. Отдельная команда не обнаружена."
    if not note and not signal:
        return match
    return RuleMatch(match.rule, getattr(match, "namespace", ""),
                     dict(getattr(match, "meta", None) or {}), note, signal)


def file_context(matches, path: Path, data: bytes | None = None) -> list:
    """Добавить контекст только просмотренным файловым правилам. Память сюда не идёт."""
    matches = list(matches)
    if not any(m.rule in FILE_FORMATS or m.rule == _SHORTCUT_COMMAND for m in matches):
        return matches
    try:
        if data is None:
            with path.open("rb") as stream:
                data = stream.read(HEAD_LIMIT)
    except OSError:
        data = b""  # неизвестный формат не даёт разрешения на автодействие
    head = data[:HEAD_LIMIT]
    result = []
    for match in matches:
        if match.rule == _SHORTCUT_COMMAND:
            result.append(_shortcut_context(match, head))
            continue
        expected = FILE_FORMATS.get(match.rule)
        if expected and not format_matches(expected, head):
            result.append(RuleMatch(match.rule, getattr(match, "namespace", ""),
                                    dict(getattr(match, "meta", None) or {}),
                                    f"Ожидался формат {expected}; контекст не подтверждён"))
        else:
            result.append(match)
    return result
