"""Состояние источников. Один цикл обновления на контекст, общий для GUI и ядра."""
from contextlib import contextmanager
from contextvars import ContextVar
from email.utils import parsedate_to_datetime
import socket
import ssl
import time
import urllib.error

from diag import events

NAMES = dict(zip(events.SOURCES, ("VirusShare", "MalwareBazaar", "ThreatFox", "URLhaus", "JA3",
             "Feodo", "SSLBL", "C2Intel", "YARA · Signature Base", "YARA · ReversingLabs",
             "YARA · Elastic", "YARA · BartBlaze", "LOLDrivers", "Манифест"), strict=True))
REASONS = dict(zip(events.ENUMS["reason"], ("Таймаут", "Отказано в доступе", "Сеть", "Ответ HTTP",
               "Неверный формат", "Неверная подпись", "Не совпал хэш", "Запись на диск", "Лимит запросов",
               "Нет данных", "Неизвестно", "Не подтверждено", "Занято", "Лимит времени", "DNS", "TLS"), strict=True))
SOURCES = events.SOURCES[:-1]
INTERVALS = (900, 1800, 3600, 14400)
_active = ContextVar("feed_run", default=None)


def error_kind(exc):
    classified = getattr(exc, "feed_reason", "")
    if classified in events.ENUMS["reason"]:
        return classified
    if isinstance(exc, urllib.error.HTTPError):
        return "rate_limit" if exc.code == 429 else "http"
    err = getattr(exc, "reason", exc)
    if isinstance(err, TimeoutError):
        return "timeout"
    if isinstance(err, socket.gaierror):
        return "dns"
    if isinstance(err, ssl.SSLError):
        return "tls"
    if isinstance(err, PermissionError):
        return "access"
    if isinstance(err, OSError) and err.errno in (28, 30):
        return "storage"
    if isinstance(err, (ValueError, TypeError)):
        return "invalid"
    if isinstance(err, (ConnectionError, OSError)) or isinstance(exc, urllib.error.URLError):
        return "network"
    if "подпис" in str(exc):
        return "signature"
    if "SHA-256" in str(exc):
        return "hash"
    return "unknown"


def retry_after(exc):
    raw = (getattr(exc, "headers", None) or {}).get("Retry-After", "")
    try:
        return max(1, min(604800, int(raw) if raw.isdigit() else
                          int(parsedate_to_datetime(raw).timestamp() - time.time()) + 1))
    except (ValueError, TypeError, OverflowError):
        return 900


def clean(raw):
    if not isinstance(raw, dict):
        return {}
    def integer(d, k):
        x = d.get(k)
        return x if type(x) is int and 0 <= x < 2**40 else 0
    data = {k: integer(raw, k) for k in ("last", "full", "next", "cycle", "started")}
    data["feeds"] = {}
    feeds = raw.get("feeds")
    if not isinstance(feeds, dict):
        return {}
    for key in SOURCES:
        row = feeds.get(key)
        if not isinstance(row, dict):
            continue
        r = {k: integer(row, k) for k in ("time", "ok", "items", "total", "duration_ms", "attempt",
                                          "http", "direct_after", "mirror_after")}
        for k in ("channel", "reason", "result"):
            if row.get(k) in events.ENUMS[k]:
                r[k] = row[k]
        data["feeds"][key] = r
    return data


def pending(data):
    return [k for k, v in data.get("feeds", {}).items() if v.get("result") != "ok"]


def due(data, now):
    if not data or not pending(data):
        return None
    return now < data["started"] or now >= min(data["started"] + 43200, data["next"])


@contextmanager
def run(previous, only=False, notify=None):
    data = clean(previous) or {"feeds": {}}
    now = int(time.time())
    retry = only and pending(data) and data["started"] <= now < data["started"] + 43200
    if not retry:
        data.update(cycle=0, started=now)
    token = _active.set((data, set(pending(data)) if retry else None, notify))
    try:
        yield data
    finally:
        _active.reset(token)


def wanted(key):
    active = _active.get()
    return not active or active[1] is None or key in active[1]


def note(key, **fields):
    active = _active.get()
    if active and key in SOURCES:
        active[0]["feeds"].setdefault(key, {}).update(fields)


def start(key):
    note(key, time=int(time.time()), result="failed", reason="", http=0, attempt=0, duration_ms=0, channel="")


def finish(key, ok, **fields):
    if ok is True:
        note(key, result="ok", ok=int(time.time()), reason="", http=0, **fields)
    else:
        note(key, result="partial" if ok else "failed", **fields)


def complete(data, ok):
    now = int(time.time())
    data["last"] = now
    if ok is True:
        data.update(full=now, cycle=0, next=now+43200)
    else:
        cycle = min(data.get("cycle", 0), len(INTERVALS)-1)
        data.update(cycle=cycle+1, next=min(now+INTERVALS[cycle], data.get("started", now)+43200))
    return data


def request(key, options, *, number=None, deadline=None):
    """До трёх запросов суммарно. Не повторять отказ проверки целостности."""
    choices = [(name, read) for name, read in options if read]
    active = _active.get()
    row = active[0]["feeds"].get(key, {}) if active else {}
    last = None
    attempt = 0
    while attempt < 3:
        if not choices or (deadline is not None and time.monotonic() >= deadline):
            break
        name, read = choices.pop(0)
        if row.get(name + "_after", 0) > time.time():
            note(key, reason="rate_limit", http=429)
            continue
        attempt += 1
        start_time = time.monotonic()
        try:
            value = read()
        except Exception as exc:
            last = exc
            reason = error_kind(exc)
            http = exc.code if isinstance(exc, urllib.error.HTTPError) else 0
            if reason == "rate_limit" or (http == 503 and (exc.headers or {}).get("Retry-After")):
                note(key, **{name + "_after": int(time.time()) + retry_after(exc)})
            elif not getattr(exc, "cached", False) and (
                    reason in ("timeout", "network", "dns") or http in (408, 500, 502, 503, 504)):
                choices.append((name, read))
            elapsed = int((time.monotonic() - start_time) * 1000)
            note(key, reason=reason, http=http, channel=name, attempt=attempt, duration_ms=elapsed)
            event = {"timeout": "DB_DOWNLOAD_TIMEOUT", "hash": "DB_HASH_MISMATCH",
                     "signature": "DB_SIGNATURE_INVALID"}.get(reason, "DB_DOWNLOAD_FAILED")
            info = events.fields(dict(event=event, source=key, channel=name, reason=reason, http=http or None,
                        list=number, attempt=attempt, duration_ms=elapsed, result="retry" if choices and attempt < 3
                        else "failed", received=getattr(exc, "received", None),
                        expected=getattr(exc, "expected", None)))
            if active and active[2]:
                active[2](info)
            else:
                events.emit("updater", **info)
        else:
            elapsed = int((time.monotonic() - start_time) * 1000)
            note(key, channel=name, attempt=attempt, duration_ms=elapsed)
            if last:
                info = events.fields(dict(event="DB_UPDATED", source=key, channel=name, list=number,
                                          attempt=attempt, duration_ms=elapsed, result="ok"))
                if active and active[2]:
                    active[2](info)
                else:
                    import logging
                    events.emit("updater", level=logging.INFO, **info)
            return value, name
    if last:
        raise last
    raise TimeoutError("Отложено до следующей попытки")


def failure(key, error):
    active = _active.get()
    if not active:
        return
    row = active[0]["feeds"].get(key, {})
    if not row.get("reason"):
        note(key, reason=error_kind(error) if error else "invalid")


def tracking():
    return _active.get() is not None


def report(data):
    import logging
    missing = len(pending(data))
    if missing:
        events.emit("updater", "DB_PARTIAL_UPDATE", missing=missing, result="partial")
    else:
        events.emit("updater", "DB_UPDATED", logging.INFO, result="ok")
