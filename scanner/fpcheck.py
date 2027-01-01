"""Разбор срабатываний для поиска ложных: что именно сработало (хэш, правило, эвристика),
откуда это в базе, чем подписан файл и насколько вероятно, что срабатывание ложное.
В отличие от check_file здесь видно всё, в том числе то, что уже подавлено подписью
или ручными исключениями."""
import os
from dataclasses import dataclass
from pathlib import Path

from scanner import overrides
from scanner.hashing import file_hashes
from scanner.relations import CONFIRM, WEAK, rule_tier, signed_partner, weak_match
from scanner.heuristics import analyze_pe, get_threshold
from scanner.signature import VALID, check_revocation, describe, inspect_signature
from scanner.yara_engine import match_details, rule_source
from scanner.yara_policy import TOOL, file_review, informational, match_kind

SYSTEM_DIRS = tuple(os.path.normcase(os.environ.get(name, default)) + os.sep for name, default in (
    ("SystemRoot", r"C:\Windows"), ("ProgramFiles", r"C:\Program Files"),
    ("ProgramFiles(x86)", r"C:\Program Files (x86)")))

LAYER_TEXT = {"hash": "Хэш", "yara": "YARA", "heuristic": "Эвристика"}


@dataclass
class Hit:
    path: str
    layer: str        # hash | yara | heuristic
    value: str        # хэш, имя правила или баллы
    source: str       # файл базы или правил
    detail: str       # описание правила, причины эвристики
    signature: str    # «Действительна: Microsoft Windows» и т. п.
    sig_valid: bool
    excluded: bool    # хэш убран или правило отключено вручную
    verdict: str      # оценка: ложное / вероятно ложное / проверить
    weak: bool = False    # слабое срабатывание (эвристика, правило класса PUA и т. п.)
    partner: str = ""     # связь с подписанным файлом из той же папки (scanner.relations)
    sha256: str = ""      # SHA-256 файла (исключение программы)
    tier: str = ""        # strong | weak | confirm; для не-YARA пусто
    kind: str = ""
    diagnostic: bool = False

    @property
    def active(self) -> bool:
        """Считается ли это срабатывание угрозой при обычной проверке."""
        if self.excluded:
            return False
        if self.tier in (CONFIRM, WEAK) or self.layer == "heuristic":
            return False
        if self.layer == "hash":
            return True
        return not self.sig_valid and not (self.partner and self.weak)

    @property
    def review(self) -> bool:
        return (not self.diagnostic and not self.excluded and not self.sig_valid and
                (self.tier == CONFIRM or
                 (self.weak and not self.partner)))


def _assess(hit: Hit) -> str:
    if hit.excluded:
        return "Исключено вручную"
    if hit.diagnostic:
        return "Только диагностика: нет независимого подтверждения"
    if hit.review and hit.kind == TOOL:
        return "Инструмент: совпадение не доказывает вредоносное использование"
    if hit.tier == CONFIRM and not hit.sig_valid:
        return "Проверить: правило второй очереди, само по себе не угроза"
    if hit.sig_valid and hit.layer != "hash":
        return "Ложное: подпись действительна, угрозой не считается"
    if hit.sig_valid:
        return "Вероятно ложное: подписанный файл в базе хэшей"
    if hit.partner and hit.weak and hit.layer != "hash":
        return f"Ложное: часть подписанной программы ({hit.partner}), угрозой не считается"
    if hit.partner:
        return f"Проверить: связан с подписанным файлом ({hit.partner}), но срабатывание сильное"
    if os.path.normcase(hit.path).startswith(SYSTEM_DIRS):
        return "Вероятно ложное: системная папка, но без подписи — проверить"
    return "Проверить"


def explain_file(path: Path, signatures, rules) -> list[Hit]:
    """Все срабатывания по файлу (пустой список, если ни один слой не сработал).
    OSError, если файл нельзя прочитать."""
    size = path.stat().st_size
    sha256, md5 = file_hashes(path)
    raw: list[tuple] = []  # слой, значение, источник, детали, исключено, слабое, очередь
    kinds = {}
    signals = []
    if size > 0:
        for digest in (sha256, md5):
            if digest in signatures:
                source = signatures.source(digest) if hasattr(signatures, "source") else ""
                raw.append(("hash", digest, source, "MD5" if len(digest) == 32 else "SHA-256",
                            overrides.hash_ignored(digest)
                             or overrides.file_excluded(sha256, "hash"), False, ""))
    if rules is not None:
        for m in match_details(rules, path, raw=True):
            description = str(m.meta.get("description", "")) if m.meta else ""
            if getattr(m, "context_note", ""):
                description += "\n" + m.context_note
            kinds[m.rule] = match_kind(m)
            if (not informational(m) and rule_tier(m) in (WEAK, CONFIRM)
                    and not overrides.rule_disabled(m.rule) and not overrides.file_excluded(sha256, "yara")):
                signals.append(m)
            raw.append(("yara", m.rule, rule_source(m), description,
                         overrides.rule_disabled(m.rule)
                          or overrides.file_excluded(sha256, "yara"),
                         weak_match(m) or rule_tier(m) == WEAK, rule_tier(m)))
    report = analyze_pe(path)
    if report.score >= get_threshold():
        raw.append(("heuristic", f"{report.score} баллов", "эвристика PE", report.summary(),
                     False, True, ""))
    if not raw:
        return []
    sig = inspect_signature(path)
    sig = check_revocation(path, sig)
    partner = ""
    if sig.status != VALID:
        found = signed_partner(path)
        partner = found[1] if found else ""
    confirmed = file_review(signals) or sig.status == "revoked" or (report.score >= get_threshold() and not partner)
    names = {m.rule for m in signals}
    hits = []
    for layer, value, source, detail, excluded, weak, tier in raw:
        hit = Hit(str(path), layer, value, source, detail, describe(sig), sig.status == VALID,
                  excluded, "", weak, partner, sha256, tier, kinds.get(value, ""))
        hit.diagnostic = tier in (WEAK, CONFIRM) and (value not in names or not confirmed)
        hit.verdict = _assess(hit)
        hits.append(hit)
    return hits


def iter_files(root: Path, recursive: bool):
    if root.is_file():
        yield root
        return
    if recursive:
        for folder, _, names in os.walk(root):
            for name in names:
                yield Path(folder) / name
    else:
        try:
            for entry in os.scandir(root):
                if entry.is_file():
                    yield Path(entry.path)
        except OSError:
            return
