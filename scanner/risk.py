"""Параллельная оценка. Только наблюдение, без команд защите и доступа к файлам/сети."""
from collections import Counter, OrderedDict
from dataclasses import dataclass, field, replace
import threading
import time

from scanner import yara_policy as policy
from scanner.signature import REVOKED, VALID, REV_OK

# Разные правила об одном свойстве не должны умножать его вес.
SECOND = {"weak": 15, "generic": 10, "confirm": 10, "tool": 5, "info": 0}
LEVELS = ((80, "Критический"), (60, "Высокий"), (40, "Подозрительный"),
          (25, "Требует внимания"), (10, "Незначительный"), (0, "Низкий"))


def _group(match, tier):
    if tier == policy.STRONG:
        return "strong"
    category = str((getattr(match, "meta", None) or {}).get("category", ""))
    if (getattr(match, "context_note", "") or category.upper() == "INFO"
            or policy.HUNTING_RE.search(f"{match.rule} {category}")):
        return "info"
    if policy.is_tool(match):
        return "tool"
    if tier == policy.CONFIRM:
        return "confirm"
    return "generic" if policy.WEAK_RE.search(match.rule) else "weak"


def yara_groups(matches, tiers=None):
    """Первая очередь только strong. Во второй сохраняется причина понижения."""
    groups = {}
    for match in matches:
        tier = tiers[id(match)] if tiers is not None else policy.rule_tier(match)
        group = _group(match, tier)
        name = match.rule.casefold()
        if SECOND.get(group, 60) > SECOND.get(groups.get(name), -1):
            groups[name] = group
    return frozenset(groups.values())


@dataclass(slots=True)
class Evidence:
    groups: frozenset[str] = field(default_factory=frozenset)
    pe: int = 0
    signature: str = ""
    revocation: str = ""
    driver: bool | None = None
    sha256_hit: bool = False
    md5_hit: bool = False
    behavior: int = 0
    network: int = 0
    # Слой, который не выполнялся, нельзя выдавать за отрицательную проверку.
    checked: tuple[str, ...] = ()

    def rules(self, matches, tiers=None):
        try:
            self.groups |= yara_groups(matches, tiers)
            if "YARA" not in self.checked:
                self.checked += ("YARA",)
        except Exception:
            _error()

    def heuristics(self, report):
        # score уже учитывает энтропию, упаковку, секции и импорты с общим PACK_CAP.
        try:
            if getattr(report, "is_pe", True):
                self.pe = max(0, min(25, int(report.score) * 2))
                self.checked += ("PE",)
        except Exception:
            _error()

    def signed(self, info):
        self.signature = info.status
        self.revocation = getattr(info, "revocation", None) or ""
        self.driver = getattr(info, "driver_policy", None)
        self.checked += ("подпись",)

    def wire(self):
        # Только встроенные типы для ограниченного unpickler рабочих процессов.
        return (tuple(self.groups), self.pe, self.signature, self.revocation, self.driver, self.checked)

    @classmethod
    def from_wire(cls, data):
        try:
            groups, pe, signature, revocation, driver, checked = data
            return cls(frozenset(groups), pe, signature, revocation, driver, checked=tuple(checked))
        except (TypeError, ValueError):
            _error()
            return cls()


@dataclass(frozen=True, slots=True)
class Assessment:
    score: int
    first: int
    second: int
    factors: tuple[tuple[str, int], ...]
    checked: tuple[str, ...]
    active: str
    groups: frozenset[str]

    @property
    def level(self):
        return next(name for floor, name in LEVELS if self.score >= floor)

    def details(self):
        return ", ".join(f"{name} {value:+d}" for name, value in self.factors) or "Нет балльных признаков"


def evaluate(evidence: Evidence, active: str = "") -> Assessment:
    first = 60 if "strong" in evidence.groups else 0
    second = min(25, sum(SECOND.get(group, 0) for group in evidence.groups))
    trust = 0
    if evidence.signature == REVOKED:
        trust = 25
    elif evidence.signature == VALID and evidence.revocation == REV_OK and evidence.driver is not False:
        trust = -15 if evidence.driver else -10
    factors = (
        ("SHA-256", 100 if evidence.sha256_hit else 0),
        ("MD5", 60 if evidence.md5_hit and not evidence.sha256_hit else 0),
        ("YARA I", first), ("YARA II", second), ("PE", evidence.pe),
        ("Подпись", trust), ("Поведение", evidence.behavior), ("Сеть", evidence.network),
    )
    # Подпись дискового образа не компенсирует признаки в памяти и поведении.
    score = 100 if evidence.sha256_hit else max(0, first + second + evidence.pe + trust
                                               + (60 if evidence.md5_hit else 0))
    score = min(100, score + evidence.behavior + evidence.network)
    return Assessment(score, first, second, tuple(f for f in factors if f[1]), evidence.checked,
                      active, evidence.groups)


_lock = threading.Lock()
_counts = Counter()
_files = OrderedDict()
_processes = OrderedDict()
FILE_LIMIT = 1024
PROCESS_LIMIT = 512
PROCESS_TTL = 1800


def _error():
    with _lock:
        _counts["errors"] += 1


def _remember(table, key, value, limit):
    table[key] = value
    table.move_to_end(key)
    if len(table) > limit:
        table.popitem(last=False)


def record_file(digest, evidence, active, *, version=None, source="file"):
    """Сравнение с живой защитой. В памяти только SHA-256 и компактные признаки."""
    try:
        result = evaluate(evidence, active)
        with _lock:
            _counts[(source, active, result.level)] += 1
            if digest:
                _remember(_files, digest, (version, result), FILE_LIMIT)
        return result
    except Exception:
        _error()
        return None


def file_result(digest, version=None):
    with _lock:
        entry = _files.get(digest)
        if entry and (version is None or entry[0] == version):
            return entry[1]
    return None


def statistics():
    with _lock:
        return dict(_counts)


def started(pid, exe):
    """Запоздавшее событие запуска не связываем с другим образом или неизвестным PID."""
    import os
    import psutil
    try:
        proc = psutil.Process(pid)
        if os.path.normcase(proc.exe()) == os.path.normcase(exe) and proc.is_running():
            return proc.create_time()
    except (OSError, ValueError, psutil.Error):
        pass
    return None


@dataclass(slots=True)
class _Process:
    seen: float
    image: Assessment | None = None
    signals: Evidence = field(default_factory=Evidence)
    last: Assessment | None = None


def process_result(pid, created):
    if not pid or not created:
        return None
    with _lock:
        row = _processes.get((pid, round(created, 3)))
        if row and time.monotonic() - row.seen < PROCESS_TTL:
            return row.last
    return None


def process(pid, created, *, image=None, memory=None, behavior=0, network=0):
    """Наблюдения одного запуска. Риск чужого кода не записывается в репутацию EXE."""
    if not pid or not created or created <= 0 or not (image or memory or behavior or network):
        return None
    try:
        # Та же точность, что в ProcInfo.key при переходе между NT и psutil.
        key = pid, round(created, 3)
        now = time.monotonic()
        with _lock:
            row = _processes.get(key)
            if row is None or now - row.seen >= PROCESS_TTL:
                row = _Process(now)
            row.seen = now
            if image is not None:
                row.image = image
            if memory is not None:
                row.signals.groups |= frozenset(memory)
                row.signals.checked = ("память",)
            row.signals.behavior = max(row.signals.behavior, behavior)
            row.signals.network = max(row.signals.network, network)
            _remember(_processes, key, row, PROCESS_LIMIT)
            image = row.image
            signals = row.signals
            dynamic = evaluate(signals, "process")
            if image:
                # Объединяем только разные группы. Доверие к образу не снижает
                # самостоятельный балл кода из памяти, поведения и сетевых событий.
                merged = evaluate(replace(signals, groups=signals.groups | image.groups), "process")
                delta = image.score - image.first - image.second
                delta = max(delta, dynamic.first + dynamic.second - merged.first - merged.second)
                total = merged.first + merged.second + delta + signals.behavior + signals.network
                extra = (("Прочие признаки файла", delta),) if delta else ()
                dynamic = replace(merged, score=min(100, total), checked=image.checked + signals.checked,
                                  factors=merged.factors + extra)
            row.last = dynamic
            _counts[("process", dynamic.level)] += 1
            return dynamic
    except Exception:
        _error()
        return None
