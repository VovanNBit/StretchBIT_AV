"""Журнал действий: что программа изменила в системе и как это отменить.

Локальные записи actions.jsonl лежат в конфигурации пользователя. Где доступен
защищённый ключ trustseal, содержимое подписывается HMAC-SHA256; несовпадение подписи
запрещает отмену. Локальный откат работает с правами исходного GUI, неподписанные
записи требуют явного подтверждения. Системный откат выполняется отдельным scoped
backend-маршрутом: данные локального журнала не являются произвольной SYSTEM-командой.
"""
import hashlib
import hmac
import json
import os
import threading
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from collections.abc import Callable

import userdata

JOURNAL_DIR = userdata.JOURNAL_DIR  # папка конфигурации пользователя (userdata.py)
JOURNAL_FILE = JOURNAL_DIR / "actions.jsonl"
BACKUP_DIR = JOURNAL_DIR / "backup"

_lock = threading.Lock()
_captured = ContextVar("journal_capture", default=None)


@contextmanager
def capture():
    """Backend оборачивает доверенные действия своим подписанным откатом с проверкой состояния."""
    rows = []
    token = _captured.set(rows)
    try:
        yield rows
    finally:
        _captured.reset(token)
UNDO_HANDLERS: dict[str, Callable[[dict], str]] = {}
# op → проверка «действие ещё в силе» (False — его уже сняли без журнала: отменять нечего)
ACTIVE_CHECKS: dict[str, Callable[[dict], bool]] = {}


def undo_op(name: str):
    """Декоратор: регистрирует функцию отката для операции с таким именем."""
    def decorator(func):
        UNDO_HANDLERS[name] = func
        return func
    return decorator


def active_check(name: str):
    """Декоратор: проверка, что действие операции name ещё в силе (см. cleanup)."""
    def decorator(func):
        ACTIVE_CHECKS[name] = func
        return func
    return decorator


class UnsignedRecord(ValueError):
    """Запись без подписи: отменять — только после подтверждения пользователя."""


SIGNED_FIELDS = ("id", "time", "title", "op", "data")


def signature(record: dict) -> str:
    """Подпись записи; пустая — ключа нет (программа без прав администратора)."""
    import trustseal
    return signature_with(record, trustseal.mac_key())


def signature_with(record: dict, key: bytes) -> str:
    """Подпись записи данным ключом (перенос журнала другой версии: service/transfer.py)."""
    if not key:
        return ""
    body = json.dumps({k: record.get(k) for k in SIGNED_FIELDS}, sort_keys=True,
                      ensure_ascii=False)
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()


def check(record: dict) -> str:
    """ok — подпись верна; unsigned — подписи нет; forged — подпись не сходится (или не
    проверить: ключа нет, а запись подписана)."""
    mac = record.get("mac") or ""
    if not mac:
        return "unsigned"
    expected = signature(record)
    return "ok" if expected and hmac.compare_digest(mac, expected) else "forged"


def _signed(record: dict) -> dict:
    mac = signature(record)
    if mac:
        record["mac"] = mac
    return record


def _read() -> list[dict]:
    if not JOURNAL_FILE.exists():
        return []
    records = []
    for line in JOURNAL_FILE.read_text(encoding="utf-8").splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def _write(records: list[dict]) -> None:
    JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
    tmp = JOURNAL_FILE.with_suffix(".jsonl.tmp")
    tmp.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records),
                   encoding="utf-8")
    os.replace(tmp, JOURNAL_FILE)  # запись через временный файл


# окно со службой (service/remote.py): у службы свой журнал (её действия: брандмауэр, AMSI,
# журнал PowerShell, VPN с правами); в окне он виден вместе со своим, запись службы —
# с пометкой where="service", отмена — у службы (journal.undo, ослабляющая операция)
_remote = None


def set_remote(backend) -> None:
    global _remote
    _remote = backend


def _service_records() -> list[dict]:
    if _remote is None:
        return []
    return [dict(r, where="service") for r in _remote.journal_list()]


def log_action(title: str, op: str, data: dict) -> str:
    """Записывает выполненное действие. op и data нужны для его отмены."""
    if _captured.get() is not None:
        import copy
        _captured.get().append({"title": title, "op": op, "data": copy.deepcopy(data)})
        return uuid.uuid4().hex
    record = _signed({"id": uuid.uuid4().hex,
                      "time": datetime.now().isoformat(timespec="seconds"),
                      "title": title, "op": op, "data": data, "undone": False, "undone_at": ""})
    try:
        from diag.log import get
        get("journal").info("Действие: %s (%s)", title, op)
    except Exception:  # noqa: S110 — дубль в app.log не обязателен
        pass
    with _lock:
        JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        with JOURNAL_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record["id"]


def log_notice(title: str, op: str, data: dict) -> str:
    """Запись-сообщение (сбой системной программы и т. п.): видна в журнале действий, но
    отменять в ней нечего. data["details"] — подробное описание (двойной щелчок)."""
    record = {"id": uuid.uuid4().hex, "time": datetime.now().isoformat(timespec="seconds"),
              "title": title, "op": op, "data": data, "undone": False, "undone_at": "",
              "notice": True}
    with _lock:
        JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        with JOURNAL_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record["id"]


def read_all() -> list[dict]:
    with _lock:
        local = _read()
    service = _service_records()
    if not service:
        return local
    return sorted(local + service, key=lambda r: r.get("time", ""))


def forget(op: str, match: Callable[[dict], bool] | None = None) -> int:
    """Убрать неотменённые записи операции op (match(data) — какие именно): действие снято
    обычным путём (VPN отключился, блокировку сняли на странице «Сеть»), отменять нечего."""
    with _lock:
        records = _read()
        kept = [r for r in records if r["undone"] or r["op"] != op
                or (match is not None and not _safe(match, r["data"]))]
        if len(kept) != len(records):
            _write(kept)
        return len(records) - len(kept)


def _safe(func, data) -> bool:
    try:
        return bool(func(data))
    except Exception:
        return False


def _still_active(record: dict) -> bool:
    check = ACTIVE_CHECKS.get(record["op"])
    if check is None:
        return True
    try:
        return bool(check(record["data"]))
    except Exception:  # проверить не удалось — запись остаётся
        return True


def cleanup() -> int:
    """Убирает неотменённые записи, отмена которых ничего не сделает: действие уже снято
    другим путём (ACTIVE_CHECKS) или это повтор того же действия с теми же данными (остаётся
    последний). Возвращает, сколько записей убрано."""
    with _lock:
        records = _read()
    seen: set[str] = set()
    drop: set[str] = set()
    for r in reversed(records):  # с конца: остаётся последняя запись из повторов
        if r["undone"]:
            continue
        key = r["op"] + json.dumps(r["data"], sort_keys=True, ensure_ascii=False)
        if key in seen or not _still_active(r):
            drop.add(r["id"])
        seen.add(key)
    if _remote is not None:
        _remote.journal_cleanup()
    if not drop:
        return 0
    with _lock:
        records = [r for r in _read() if r["id"] not in drop]
        _write(records)
    try:
        from diag.log import get
        get("journal").info("Журнал: убрано записей, которые уже сняты или повторяются: %d",
                            len(drop))
    except Exception:  # noqa: S110 — дубль в app.log не обязателен
        pass
    return len(drop)


def describe(record: dict) -> str:
    """Что сделает отмена: операция и её данные (для вопроса о записи без подписи)."""
    data = json.dumps(record.get("data"), ensure_ascii=False, indent=1)
    return f"{record.get('title', '')}\nОперация: {record.get('op')}\nДанные:\n{data[:1500]}"


def record_digest(record):
    body = {key: record.get(key) for key in (*SIGNED_FIELDS, "mac")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def undo(record_id: str, unsigned_ok: bool = False, *, verified_digest=None) -> str:
    """Отменяет действие. При неудаче бросает ValueError или OSError, запись остаётся.
    Запись без подписи — UnsignedRecord, пока не передано unsigned_ok (пользователь видел,
    что будет сделано, и согласился)."""
    with _lock:
        record = next((r for r in _read() if r["id"] == record_id), None)
    if record is None and _remote is not None and \
            any(r["id"] == record_id for r in _service_records()):
        return _remote.journal_undo(record_id)
    if record is None:
        raise ValueError("Запись журнала не найдена")
    if record.get("notice"):
        raise ValueError("Это запись о сбое: отменять нечего")
    if record["undone"]:
        raise ValueError("Это действие уже отменено")
    handler = UNDO_HANDLERS.get(record["op"])
    if handler is None:
        raise ValueError("Для этого действия откат не поддерживается")
    # Подтверждение backend используется только исходным GUI для его же непривилегированного
    # отката. IPC journal.undo не принимает этот параметр и не передаёт его в SYSTEM.
    state = "ok" if isinstance(verified_digest, str) and \
        hmac.compare_digest(record_digest(record), verified_digest) else check(record)
    if state == "forged":
        raise ValueError("Запись журнала изменена не программой (подпись не сходится) — "
                         "отменять её нельзя")
    if state == "unsigned" and not unsigned_ok:
        raise UnsignedRecord(describe(record))

    from diag import features
    with features.track("journal.undo") as run:
        run.fact("op", record["op"])
        message = handler(record["data"])

    with _lock:
        records = _read()
        for r in records:
            if r["id"] == record_id:
                r["undone"] = True
                r["undone_at"] = datetime.now().isoformat(timespec="seconds")
        _write(records)
    return message


def mark_undone(ids, expected):
    """Только отметка после scoped backend-отката; изменившуюся/новую запись не затирать."""
    with _lock:
        records = _read()
        for row in records:
            if row.get("id") in ids:
                old = expected.get(row["id"])
                if old is None or any(row.get(key) != old.get(key) for key in (*SIGNED_FIELDS, "mac")):
                    raise ValueError("Журнал изменился после выбора действия")
                row["undone"] = True
                row["undone_at"] = datetime.now().isoformat(timespec="seconds")
        _write(records)
