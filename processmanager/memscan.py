"""Проверка памяти процессов правилами YARA.

Быстрый режим (по умолчанию) проверяет только приватную память процесса (кучи, стеки,
внедрённый и распакованный код) и модули с правами RWX. Отображённые файлы и обычные
модули (DLL) занимают бо́льшую часть памяти, но лежат на диске и проверяются сканером
файлов: их чтение и было главной причиной долгой проверки. Память читает модуль на C++
(scanner/_native, отпускает GIL), без него работает запасной вариант на ctypes.
Полный режим (вся память, как rules.match(pid=...)) включается флажком в диспетчере.
"""
import importlib
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yara

from scanner import overrides
from scanner.yara_engine import load_rules
from scanner.yara_policy import CONFIRM, STRONG, TOOL, RuleMatch, matches_kind, rule_tier

def _load_native_reader() -> Callable[..., list] | None:
    """read_regions из нативного модуля scanner/_native (C++) или None, если он не собран."""
    try:
        native = importlib.import_module("scanner._native")
    except ImportError:
        return None
    reader = getattr(native, "read_regions", None)
    return reader if callable(reader) else None


_read_native: Callable[..., list] | None = _load_native_reader()

RULES_ROOT = Path(__file__).resolve().parent.parent / "signatures" / "rules"
MEMORY_RULES_DIR = RULES_ROOT / "memory"
SCAN_TIMEOUT = 30  # секунд на один процесс
MAX_REGION = 16 * 1024 * 1024    # регионы больше (огромные кучи браузеров) пропускаются
MAX_TOTAL = 128 * 1024 * 1024    # не больше стольких байт с одного процесса
PORTION = 16 * 1024 * 1024       # читается и проверяется порциями: меньше пик памяти
BATCH = 4 * 1024 * 1024          # мелкие регионы склеиваются в блоки: меньше вызовов YARA
GAP = b"\0" * 256                # разделитель склеенных регионов

_cache: dict[str, object] = {}
_lock = threading.Lock()


ELASTIC_DIR = RULES_ROOT / "community" / "elastic"  # сигнатуры Elastic написаны для памяти
# правила, которые для памяти не нужны и при этом медленнее всех: уязвимые драйверы ищутся
# среди файлов .sys, веб-шеллы — среди страниц PHP/ASP/JSP на диске
NOT_FOR_MEMORY = r"vuln_?driver|webshell"


def get_rules(kind: str):
    """kind: 'all' — все правила проекта (для файлов);
    'memory' — правила для памяти (свои и Elastic), быстро;
    'memory_all' — все правила, кроме бесполезных для памяти (NOT_FOR_MEMORY).
    Компилируются один раз за запуск программы (и кэшируются на диске). Может вернуть None."""
    with _lock:
        if kind not in _cache:
            if kind == "memory":
                rules, _ = load_rules([MEMORY_RULES_DIR, ELASTIC_DIR], skip=NOT_FOR_MEMORY,
                                      purpose="memory")
            elif kind == "memory_all":
                rules, _ = load_rules(RULES_ROOT, skip=NOT_FOR_MEMORY, purpose="memory")
            else:
                rules, _ = load_rules(RULES_ROOT)
            _cache[kind] = rules
        return _cache[kind]


def shared_rules(rules_dir: Path):
    """Правила для проверки файлов. Для папки signatures/rules — общая копия на всю
    программу (каждая копия 10 тыс. правил занимает около 40 МБ памяти)."""
    if Path(rules_dir).resolve() == RULES_ROOT.resolve():
        return get_rules("all")
    rules, _ = load_rules(Path(rules_dir))
    return rules


def reset_cache() -> None:
    """После обновления баз сбрасывает правила и результаты проверки памяти."""
    from processmanager import memcache
    memcache.forget()  # правила обновились: запомненные результаты не годятся
    with _lock:
        _cache.clear()


def backend() -> str:
    return "native (C++)" if _read_native is not None else "python (ctypes)"


def kernel_process(pid: int, ppid: int, exe: str) -> bool:
    """Процесс ядра без файла: System Idle (0), System (4) и его дети без файла — Secure
    System, Registry, Memory Compression. Пользовательского кода в них нет (System — потоки
    ядра, Registry — данные кустов реестра, Memory Compression — сжатые страницы других
    процессов, Secure System — изолированная память VBS), поэтому YARA по их памяти ничего
    не даст; угрозы уровня ядра — это драйверы. smss.exe (тоже ребёнок System) — с файлом,
    проверяется как обычный системный процесс."""
    return pid in (0, 4) or (ppid == 4 and not os.path.isabs(exe or ""))


@dataclass
class MemResult:
    status: str  # clean | match | signed | check | tool | denied | timeout | error | kernel | own
    # signed: совпадение в процессе с действительной подписью — скорее ложное
    matches: list[str] = field(default_factory=list)
    message: str = ""
    scanned: int = 0  # байт проверено
    cached: bool = False      # не сканировался: системный процесс не изменился (memcache)
    checked_at: float = 0.0   # когда проверен на самом деле (для cached)
    tiers: dict[str, str] = field(default_factory=dict)  # без строк/дампов памяти

    def text(self) -> str:
        if self.status == "clean" and self.cached:
            return time.strftime("Чисто (не изменился с %H:%M)", time.localtime(self.checked_at))
        if self.status == "clean":
            return "Чисто"
        if self.status == "match":
            return "Найдено: " + ", ".join(self.matches)
        if self.status == "signed":
            return "Проверить (программа подписана): " + ", ".join(self.matches)
        if self.status == "check":
            label = "вторая очередь YARA" if self.tiers and all(
                tier == CONFIRM for tier in self.tiers.values()) else "YARA"
            return f"Проверить ({label}): " + ", ".join(self.matches)
        if self.status == "tool":
            return "Инструмент: " + ", ".join(self.matches)
        if self.status == "timeout":
            return "Таймаут" + (": " + ", ".join(self.matches) if self.matches else "")
        if self.status == "denied":
            return "Нет доступа"
        if self.status == "own":
            return "Не проверяется: StretchBIT (в памяти — правила YARA)"
        if self.status == "kernel":
            return "Не проверяется: процесс ядра без файла"
        return "Ошибка"


def _read_python(pid: int, max_region: int, max_total: int,
                 start: int = 0) -> tuple[list[tuple[int, bytes]], int]:
    """Запасной вариант без C++: то же самое через ctypes."""
    from processmanager import memdeep
    k32 = memdeep.kernel32
    handle = k32.OpenProcess(memdeep.PROCESS_QUERY_INFORMATION | memdeep.PROCESS_VM_READ,
                             False, pid)
    if not handle:
        raise PermissionError(f"OpenProcess: {memdeep.ctypes.GetLastError()}")
    try:
        result, total = [], 0
        for r in memdeep.list_regions(handle):
            if r.base < start:
                continue
            readable = (r.state == memdeep.MEM_COMMIT and r.protect
                        and not r.protect & (memdeep.PAGE_GUARD | memdeep.PAGE_NOACCESS))
            wanted = r.type == memdeep.MEM_PRIVATE or (
                r.type == memdeep.MEM_IMAGE
                and r.protect & 0xFF == memdeep.PAGE_EXECUTE_READWRITE)
            if not (readable and wanted and r.size <= max_region):
                continue
            if total and total + r.size > max_total:
                return result, r.base
            data = memdeep.read_memory(handle, r.base, min(r.size, max_total))
            if data:
                result.append((r.base, data))
                total += len(data)
        return result, 0
    finally:
        k32.CloseHandle(handle)


def read_portion(pid: int, start: int = 0, portion: int | None = None,
                 max_region: int | None = None) -> tuple[list[tuple[int, bytes]], int]:
    """Порция приватной памяти: ([(адрес, данные)], адрес продолжения или 0).
    OSError, если нет доступа."""
    portion = PORTION if portion is None else portion
    max_region = MAX_REGION if max_region is None else max_region
    if _read_native is not None:
        return _read_native(pid, max_region, portion, True, start)
    return _read_python(pid, max_region, portion, start)


def read_regions(pid: int, max_region: int | None = None,
                 max_total: int | None = None) -> list[tuple[int, bytes]]:
    """Вся проверяемая память процесса сразу (до max_total байт)."""
    max_total = MAX_TOTAL if max_total is None else max_total
    result, total, start = [], 0, 0
    while True:
        chunk, start = read_portion(pid, start, max_region=max_region)
        result += chunk
        total += sum(len(d) for _, d in chunk)
        if not start or total >= max_total:
            return result


def _batches(regions: list[tuple[int, bytes]]):
    """Склеивает мелкие регионы в блоки до BATCH байт, крупные отдаёт как есть."""
    parts, size = [], 0
    for _, data in regions:
        if len(data) >= BATCH:
            yield data
            continue
        if size + len(data) > BATCH and parts:
            yield GAP.join(parts)
            parts, size = [], 0
        parts.append(data)
        size += len(data) + len(GAP)
    if parts:
        yield GAP.join(parts)


def scan_process(rules, pid: int, timeout: int = SCAN_TIMEOUT, full: bool = False) -> MemResult:
    """Сканирует память процесса правилами YARA (full=True: всю память, медленно)."""
    if rules is None:
        return MemResult("error", message="Нет скомпилированных правил")
    import ownproc
    if ownproc.is_own_process(pid):
        return MemResult("error", message="Память движка StretchBIT содержит YARA-базы и не сканируется")
    if full:
        return _scan_full(rules, pid, timeout)
    deadline = time.monotonic() + timeout
    found: dict[tuple[str, str], object] = {}  # до оценки сохраняем meta и namespace
    scanned, start, first = 0, 0, True
    while True:  # порциями: в памяти одновременно не больше PORTION байт чужого процесса
        try:
            regions, start = read_portion(pid, start)
        except OSError as e:
            if first:
                return MemResult("denied", message=str(e))  # нет прав, защищённый или завершён
            break  # процесс завершился посреди проверки: что успели, то проверили
        except Exception as e:
            return MemResult("error", message=str(e))
        first = False
        for block in _batches(regions):
            left = deadline - time.monotonic()
            if left <= 0:
                return MemResult("timeout", [m.rule for m in found.values()], scanned=scanned)
            try:
                # fast: каждая строка ищется до первого совпадения, этого достаточно
                matches = rules.match(data=block, timeout=max(1, int(left)), fast=True)
            except yara.TimeoutError:
                return MemResult("timeout", [m.rule for m in found.values()], scanned=scanned)
            except yara.Error as e:
                return MemResult("error", [m.rule for m in found.values()],
                                 message=str(e), scanned=scanned)
            scanned += len(block)
            for m in matches:
                if not overrides.rule_disabled(m.rule):
                    namespace = getattr(m, "namespace", "")
                    found[(namespace, m.rule)] = RuleMatch(m.rule, namespace,
                                                          dict(getattr(m, "meta", None) or {}))
        del regions
        if not start or scanned >= MAX_TOTAL:
            break
    return match_result(list(found.values()), scanned=scanned)


def match_status(found: list) -> str:
    """Те же rule_tier и тип находки, что для файлов. Нужны совпадения с meta, не имена."""
    if not found:
        return "clean"
    if any(rule_tier(m) == STRONG for m in found):
        return "match"
    return "tool" if matches_kind(found) == TOOL else "check"


def match_result(matches: list, scanned: int = 0) -> MemResult:
    """Оба режима памяти: исключения, очереди и тип вычисляются до потери метаданных."""
    active = [m for m in matches if not overrides.rule_disabled(m.rule)]
    return MemResult(match_status(active), list(dict.fromkeys(m.rule for m in active)),
                     scanned=scanned, tiers={f"{getattr(m, 'namespace', '')}:{m.rule}":
                                              rule_tier(m) for m in active})


def by_signature(res: MemResult, exe: str) -> MemResult:
    """Подпись программы процесса: совпадение у подписанной — «проверить» (signed), только
    вторая очередь у подписанной — не учитывается (чисто)."""
    if res.status not in ("match", "check", "tool") or not exe:
        return res
    from scanner.signature import VALID, inspect_signature
    try:
        valid = inspect_signature(Path(exe)).status == VALID
    except OSError:
        return res
    if valid:
        # Подпись снимает только явно вторую очередь, не слабое правило/инструмент.
        second = bool(res.tiers) and all(tier == CONFIRM for tier in res.tiers.values())
        res.status = "clean" if res.status == "check" and second else (
            "signed" if res.status == "match" else res.status)
    return res


def _scan_full(rules, pid: int, timeout: int) -> MemResult:
    try:
        matches = rules.match(pid=pid, timeout=timeout, fast=True)
    except yara.Error as e:
        name_and_text = (type(e).__name__ + str(e)).lower()
        if "timeout" in name_and_text:
            return MemResult("timeout")
        return MemResult("denied", message=str(e))  # нет прав, защищённый или завершённый процесс
    except Exception as e:
        return MemResult("error", message=str(e))
    return match_result(list(matches))
