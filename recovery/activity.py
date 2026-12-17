"""События работы программы: что делал пользователь и что нашла программа.

record() пишет событие в EVENTS_FILE (JSON Lines, хранится KEEP_DAYS дней) и дублирует его в
технический журнал logs/app.log. События читает окно «Ложные срабатывания»
(analyzer/fpwindow.py: файлы, на которые срабатывала защита за последние дни).

Отчёт о работе (периоды по 3 дня, папка outbox, отправка автору) убран 15.11.2026: отправки
так и не появилось, а для разработчика есть «Сведения для разработчика» (diag/bundle.py) с
полным журналом.
"""
import json
import math
import threading
import time

import datadirs

ACTIVITY_DIR = datadirs.REPORTS / "activity"
EVENTS_FILE = ACTIVITY_DIR / "events.jsonl"
KEEP_DAYS = 90                                 # старые события удаляются
DAY = 86400

_lock = threading.Lock()


def record(kind: str, text: str, **details) -> None:
    """Добавляет событие. Ошибки записи не мешают работе программы."""
    item = {"time": time.time(), "kind": kind, "text": text}
    if details:
        item["details"] = details
    try:
        from diag.log import get
        get("activity").info("[%s] %s%s", kind, text,
                             f" {json.dumps(details, ensure_ascii=False, default=str)}"
                             if details else "")
    except Exception:  # noqa: S110 — дубль в app.log не обязателен
        pass
    try:
        with _lock:
            ACTIVITY_DIR.mkdir(parents=True, exist_ok=True)
            with EVENTS_FILE.open("a+b") as f:
                # После аварийного обрыва не приклеивать новое событие к оборванному.
                if f.tell():
                    f.seek(-1, 2)
                    if f.read(1) != b"\n":
                        f.write(b"\n")
                f.write((json.dumps(item, ensure_ascii=False, default=str) + "\n").encode())
    except OSError:
        pass


def _read_events(since: float, until: float | None = None, *, strict: bool) -> list[dict]:
    # Просмотр может показать целые записи. Перезапись допустима только после полного чтения.
    events = []
    for line in EVENTS_FILE.read_bytes().splitlines():
        try:
            item = json.loads(line.decode("utf-8"))
            stamp = item.get("time") if isinstance(item, dict) else None
            if type(stamp) not in (int, float) or not math.isfinite(stamp):
                raise ValueError("Повреждена запись журнала действий")
        except (ValueError, OverflowError, RecursionError):
            if strict:
                raise
            continue
        if stamp >= since and (until is None or stamp < until):
            events.append(item)
    return events


def read_events(since: float = 0.0, until: float | None = None) -> list[dict]:
    try:
        return _read_events(since, until, strict=False)
    except OSError:
        return []


def trim(now: float | None = None) -> None:
    """Удаляет события старше KEEP_DAYS дней."""
    border = (now or time.time()) - KEEP_DAYS * DAY
    with _lock:
        try:
            events = _read_events(border, strict=True)
            tmp = EVENTS_FILE.with_suffix(".tmp")
            tmp.write_text("".join(json.dumps(e, ensure_ascii=False, default=str) + "\n"
                                   for e in events), encoding="utf-8")
            tmp.replace(EVENTS_FILE)
        except FileNotFoundError:
            return
        except (OSError, ValueError, OverflowError, RecursionError) as error:
            from diag.log import get
            get("activity").warning("Очистка журнала отменена, оригинал сохранён (%s)", type(error).__name__)
