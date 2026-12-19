"""Общие исключения проекта и личные исключения профиля.

gui.py, dev_gui.py и локальная Test из dist изменяют списки проекта. В остальных
копиях программы и драйверы из поставки остаются неизменными. Собственные исключения
драйверов и сети там сохраняются в профиле. Доверие к программам по SHA-256 в профиле
управляется отдельно через whitelist. Автозапуск и проверки системы всегда личные.
"""
import json
import os
import threading
from datetime import datetime
from pathlib import Path

import trustseal
import userdata
from diag import edition

EXCLUSIONS_FILE = userdata.EXCLUSIONS_FILE  # папка конфигурации пользователя
RELEASE_FILE = edition.DATA_ROOT / "signatures" / "release_exclusions.json"
RELEASE_CATEGORIES = {"drivers", "programs", "network"}
CATEGORY_TEXT = {"autoruns": "Автозапуск", "checks": "Проверка системы",
                 "drivers": "Драйверы", "programs": "Программы",
                 "network": "Мониторинг сети"}
_lock = threading.Lock()


def fingerprint(path) -> list | None:
    """[размер, время изменения] файла. Исключение действует, пока файл не менялся."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_size, st.st_mtime_ns]


def entry_key(e) -> str:
    return f"{e.kind}|{e.location}|{e.name}|{e.command}"


def finding_key(f) -> str:
    return f"{f.category}|{f.title}|{f.status}|{f.detail}"


def hit_key(h) -> str:
    return f"policy|{h.hive}|{h.path}|{h.name}|{h.value}"


def _file(category: str) -> Path:
    if category in RELEASE_CATEGORIES and edition.edits_project():
        return RELEASE_FILE
    return EXCLUSIONS_FILE


def _read_file(path: Path) -> dict:
    try:
        if path == EXCLUSIONS_FILE:  # файл пользователя — через защиту от подмены
            data = json.loads(trustseal.read(path).decode("utf-8"))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _read() -> dict:
    data = _read_file(EXCLUSIONS_FILE)
    # Не превращать произвольные записи профиля в доверенные хэши программ.
    data.pop("programs", None)
    for category, entries in _read_file(RELEASE_FILE).items():
        if category in RELEASE_CATEGORIES and isinstance(entries, dict):
            local = data.get(category)
            data[category] = {**(local if isinstance(local, dict) else {}), **entries}
    return data


def _save(data: dict, path: Path = EXCLUSIONS_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # запись через временный файл
    if path == EXCLUSIONS_FILE:
        trustseal.saved(path)
    from scanner import whitelist
    whitelist.forget_trusted()


def load() -> dict:
    """Все исключения. Читается один раз на проверку, дальше используется matches()."""
    with _lock:
        return _read()


def matches(data: dict, category: str, key: str, fp=None) -> bool:
    item = data.get(category, {}).get(key)
    return item is not None and item.get("fp") == fp


def add(category: str, key: str, title: str, detail: str = "", fp=None) -> None:
    with _lock:
        path = _file(category)
        if path == RELEASE_FILE:
            from diag.anon import anonymize_user
            detail = anonymize_user(detail)
        elif category == "programs":
            raise PermissionError("Для личного доверия к программе используйте белый список")
        data = _read_file(path)
        data.setdefault(category, {})[key] = {
            "title": title, "detail": detail, "fp": fp,
            "added": datetime.now().isoformat(timespec="seconds")}
        _save(data, path)


def remove(category: str, key: str) -> bool:
    with _lock:
        path = _file(category)
        data = _read_file(path)
        if data.get(category, {}).pop(key, None) is None:
            return False
        _save(data, path)
        return True


def program_key(exe: str, publisher: str | None = None, sha256: str = "") -> str:
    """Ключ программы, одинаковый на любом компьютере: имя файла и издатель подписи, а у
    неподписанной — имя файла и SHA-256 (обновится файл — исключение перестанет действовать)."""
    name = os.path.basename(exe).lower()
    return f"{name}|pub:{publisher}" if publisher else f"{name}|sha256:{sha256.lower()}"


def items() -> list[dict]:
    """Плоский список для показа: категория, ключ, название, подробности, дата."""
    result = []
    for category, entries in load().items():
        editable = _read_file(_file(category)).get(category, {}) if category in RELEASE_CATEGORIES else entries
        for key, item in entries.items():
            result.append({"category": category, "key": key, "editable": key in editable,
                           "title": item.get("title", ""),
                           "detail": item.get("detail", ""), "added": item.get("added", "")})
    return sorted(result, key=lambda i: i["added"], reverse=True)
