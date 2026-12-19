"""Ручная правка баз против ложных срабатываний: хэши, убранные из базы, отключённые
правила YARA и исключённые программы (файл по SHA-256: не судить его по хэшу и/или по YARA —
остальные слои действуют, в отличие от белого списка). Обновление баз скачивает файлы
заново, а эти списки продолжают действовать поверх них.

Два файла, читаются вместе:
• signatures/release_overrides.json — общие правила из проекта. Их меняют только
  gui.py, dev_gui.py и локальная Test из dist;
• overrides.json в профиле — личные изменения в остальных копиях.
Каждое изменение пишется в журнал действий с возможностью отмены.

«confirm» (с 15.11.2026) — правила YARA второй очереди: в одиночку не делают находку, только
подтверждают находку первой очереди (scanner/relations.rule_tier, engine.analyze). Туда —
правила с ложными срабатываниями вместо отключения: отключённое не помогает совсем."""
import json
import os
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

import trustseal
import userdata
from diag import edition
from recovery import journal
from recovery.journal import active_check, undo_op

OVERRIDES_FILE = userdata.OVERRIDES_FILE  # папка конфигурации пользователя
RELEASE_FILE = edition.DATA_ROOT / "signatures" / "release_overrides.json"
KINDS = ("hashes", "rules", "files", "confirm")

_lock = threading.Lock()
_cache: tuple[tuple, dict] | None = None  # (время изменения обоих файлов, данные)


def _mtime(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def read_file(path: Path) -> dict:
    """Один файл: {"hashes": {...}, "rules": {...}, "files": {...}}."""
    try:
        if path == OVERRIDES_FILE:  # файл пользователя — через защиту от подмены
            data = json.loads(trustseal.read(path).decode("utf-8"))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {kind: dict(data.get(kind) or {}) for kind in KINDS}


def write_file(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({k: data.get(k, {}) for k in KINDS}, ensure_ascii=False,
                              indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    if path == OVERRIDES_FILE:
        trustseal.saved(path)


def merge(*sources: dict) -> dict:
    """Объединение файлов. Для одинакового SHA-256 действуют слои из обоих списков."""
    result = {kind: {} for kind in KINDS}
    for data in sources:
        for kind in KINDS:
            for key, item in (data.get(kind) or {}).items():
                if kind == "files" and key in result[kind]:
                    layers = set(result[kind][key].get("layers", [])) | set(item.get("layers", []))
                    item = {**item, "layers": sorted(layers)}
                result[kind][key] = item
    return result


def load() -> dict:
    """{"hashes": {хэш: {...}}, "rules": {имя: {...}}, "files": {sha256: {"layers": [...]}}}
    из обоих файлов. Перечитывается при изменении любого из них."""
    global _cache
    stamp = (_mtime(RELEASE_FILE), _mtime(OVERRIDES_FILE), str(RELEASE_FILE), str(OVERRIDES_FILE))
    with _lock:
        if _cache is None or _cache[0] != stamp:
            _cache = (stamp, merge(read_file(RELEASE_FILE), read_file(OVERRIDES_FILE)))
        return _cache[1]


def target_file() -> Path:
    """Общие правила редактируются только из рабочей копии проекта."""
    return RELEASE_FILE if edition.edits_project() else OVERRIDES_FILE


def _journal_data(**data) -> dict:
    return {**data, "project": edition.edits_project()}


def _same_scope(data: dict) -> bool:
    # Старые записи поставлявшейся Test никогда не дают права на откат в проекте.
    return data.get("project", not getattr(sys, "frozen", False)) == edition.edits_project()


def _check_scope(data: dict) -> None:
    if not _same_scope(data):
        raise ValueError("Откройте журнал в той копии, где было добавлено исключение")


def _add(kind: str, key: str, info: dict) -> None:
    path = target_file()
    if path == RELEASE_FILE:
        from diag.anon import anonymize_user
        for field in ("path", "source"):
            if info.get(field):
                info[field] = anonymize_user(info[field])
    data = read_file(path)
    data[kind][key] = info
    write_file(path, data)


def _remove(kind: str, key: str) -> bool:
    path = target_file()
    data = read_file(path)
    if data[kind].pop(key, None) is None:
        return False
    write_file(path, data)
    return True


def version() -> str:
    """Меняется при каждой правке: кэш вердиктов по нему понимает, что пора перепроверить."""
    return f"{_mtime(RELEASE_FILE)}.{_mtime(OVERRIDES_FILE)}"


def hash_ignored(digest: str) -> bool:
    return digest.lower() in load()["hashes"]


def rule_disabled(name: str) -> bool:
    return name in load()["rules"]


FILE_LAYERS = {"hash": "базы хэшей", "yara": "правила YARA"}


def file_excluded(digest: str, layer: str) -> bool:
    """Программа (по SHA-256) исключена из слоя hash или yara."""
    info = load()["files"].get((digest or "").lower())
    return bool(info) and layer in info.get("layers", [])


def filter_reason(digest: str, reason: str | None) -> str | None:
    """Вердикт движка с учётом исключённых программ: срабатывание исключённого слоя
    (хэш, YARA) не считается угрозой."""
    if not reason or not digest or not load()["files"]:
        return reason
    if reason.startswith("hash match") and file_excluded(digest, "hash"):
        return None
    if reason.startswith("YARA") and file_excluded(digest, "yara"):
        return None
    return reason


def exclude_file(digest: str, path: str, layers: list[str], note: str = "") -> bool:
    """Исключить программу из слоёв layers (hash, yara). Пишется в журнал с откатом."""
    digest = digest.lower()
    # При добавлении общего правила не захватывать слои из личного профиля Test.
    old = read_file(target_file())["files"].get(digest)
    merged = sorted(set(layers) | set(old.get("layers", []) if old else []))
    if old and merged == sorted(old.get("layers", [])):
        return False
    _add("files", digest, {"path": path, "layers": merged, "note": note, "added_at": _now()})
    what = " и ".join(FILE_LAYERS[x] for x in layers if x in FILE_LAYERS)
    journal.log_action(f"Программа «{os.path.basename(path) or digest[:16]}» исключена из "
                       f"проверки: {what}", "fp_file_include", _journal_data(hash=digest, path=path))
    return True


def exclude_sha256(digest: str) -> bool:
    """Исключение разработчика без исходного файла: только рабочая копия проекта."""
    digest = digest.strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("нужен SHA-256: ровно 64 шестнадцатеричных символа")
    if target_file() != RELEASE_FILE:
        raise PermissionError("глобальные исключения доступны только из проекта")
    return exclude_file(digest, "", ["hash", "yara"],
                        note="ложное срабатывание: SHA-256 введён разработчиком")


def include_file(digest: str) -> bool:
    return _remove("files", digest.lower())


@active_check("fp_file_include")
def _file_active(d: dict) -> bool:
    return not _same_scope(d) or d["hash"] in read_file(target_file())["files"]


@undo_op("fp_file_include")
def _undo_file(d: dict) -> str:
    _check_scope(d)
    include_file(d["hash"])
    return f"Программа снова проверяется всеми слоями: {os.path.basename(d.get('path') or '')}"


def active_rules(names: list[str]) -> list[str]:
    """Сработавшие правила без отключённых вручную."""
    disabled = load()["rules"]
    return [n for n in names if n not in disabled]


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def ignore_hash(digest: str, path: str = "", source: str = "", note: str = "") -> bool:
    """Убирает хэш из базы (поверх скачанных файлов). False, если он уже убран."""
    digest = digest.strip().lower()
    if digest in read_file(target_file())["hashes"]:
        return False
    _add("hashes", digest, {"path": path, "source": source, "note": note, "added_at": _now()})
    name = os.path.basename(path) or digest[:16]
    journal.log_action(f"Хэш «{name}» убран из базы сигнатур (ложное срабатывание)",
                       "fp_hash_restore", _journal_data(hash=digest, path=path))
    return True


def restore_hash(digest: str) -> bool:
    return _remove("hashes", digest.strip().lower())


def disable_rule(name: str, source: str = "", note: str = "") -> bool:
    """Отключает правило YARA по имени. False, если оно уже отключено."""
    if name in read_file(target_file())["rules"]:
        return False
    _add("rules", name, {"source": source, "note": note, "added_at": _now()})
    journal.log_action(f"Правило YARA {name} отключено (ложное срабатывание)",
                       "fp_rule_enable", _journal_data(rule=name))
    return True


def enable_rule(name: str) -> bool:
    return _remove("rules", name)


def rule_confirm(name: str) -> bool:
    """Правило второй очереди: только подтверждает находку других слоёв."""
    return name in load()["confirm"]


def confirm_rule(name: str, source: str = "", note: str = "") -> bool:
    """Перевести правило во вторую очередь. False, если оно уже там."""
    if name in read_file(target_file())["confirm"]:
        return False
    _add("confirm", name, {"source": source, "note": note, "added_at": _now()})
    journal.log_action(f"Правило YARA {name} — во второй очереди (только подтверждает)",
                       "fp_rule_unconfirm", _journal_data(rule=name))
    return True


def unconfirm_rule(name: str) -> bool:
    return _remove("confirm", name)


@active_check("fp_hash_restore")
def _hash_active(d: dict) -> bool:
    return not _same_scope(d) or d["hash"] in read_file(target_file())["hashes"]


@active_check("fp_rule_enable")
def _rule_active(d: dict) -> bool:
    return not _same_scope(d) or d["rule"] in read_file(target_file())["rules"]


@undo_op("fp_hash_restore")
def _undo_hash(d: dict) -> str:
    _check_scope(d)
    restore_hash(d["hash"])
    return f"Хэш снова в базе: {os.path.basename(d.get('path') or '') or d['hash'][:16]}"


@active_check("fp_rule_unconfirm")
def _confirm_active(d: dict) -> bool:
    return not _same_scope(d) or d["rule"] in read_file(target_file())["confirm"]


@undo_op("fp_rule_unconfirm")
def _undo_confirm(d: dict) -> str:
    _check_scope(d)
    unconfirm_rule(d["rule"])
    return f"Правило {d['rule']} снова в первой очереди"


@undo_op("fp_rule_enable")
def _undo_rule(d: dict) -> str:
    _check_scope(d)
    enable_rule(d["rule"])
    return f"Правило {d['rule']} снова включено"
