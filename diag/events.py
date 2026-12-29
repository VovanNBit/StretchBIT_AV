"""Коды диагностики. Никаких свободных строк из журналов и исключений."""
import json
import logging
import re
import sys

TITLES = {
    "CORE_CONNECTION_TIMEOUT": "Ожидание ядра истекло",
    "CORE_PROCESS_MISSING": "Процесс ядра отсутствует",
    "CORE_ACCESS_DENIED": "Нет доступа к ядру",
    "CORE_IDENTITY_FAILED": "Подлинность ядра не подтверждена",
    "CORE_CONNECTION_LOST": "Связь с ядром потеряна",
    "CORE_CONNECTION_RESTORED": "Связь с ядром восстановлена",
    "CORE_VERSION_MISMATCH": "Версии окна и ядра различаются",
    "CORE_BUSY": "Подключение отложено",
    "DB_DOWNLOAD_TIMEOUT": "Таймаут загрузки",
    "DB_DOWNLOAD_FAILED": "Ошибка загрузки",
    "DB_SIGNATURE_INVALID": "Ошибка подписи зеркала",
    "DB_HASH_MISMATCH": "Хэш файла не совпадает",
    "DB_PARTIAL_UPDATE": "Базы обновлены частично",
    "DB_UPDATED": "Обновление завершено",
    "GUI_FREEZE": "Интерфейс не отвечает",
    "GUI_RECOVERED": "Интерфейс снова отвечает",
    "PROCESS_UNEXPECTED_EXIT": "Нештатное завершение",
    "PROCESS_PYTHON_ERROR": "Исключение Python",
    "PROCESS_NATIVE_ERROR": "Нативная ошибка",
    "PROCESS_EXIT": "Штатное завершение",
    "PROCESS_SETUP_EXIT": "Закрытие при установке",
}
SOURCES = ("virusshare", "malwarebazaar", "threatfox", "urlhaus", "ja3", "feodo", "sslbl",
           "c2intel", "signature-base", "reversinglabs", "elastic", "bartblaze", "loldrivers", "manifest")
ENUMS = {
    "event": tuple(TITLES),
    "source": SOURCES,
    "channel": ("mirror", "direct"),
    "reason": ("timeout", "access", "network", "http", "invalid", "signature", "hash", "storage",
               "rate_limit", "missing", "unknown", "identity", "busy", "budget", "dns", "tls"),
    "result": ("ok", "retry", "failed", "partial", "deferred"),
    "severity": ("delay", "warning", "serious", "critical"),
    "screen": ("home", "scan", "protection", "network", "journal", "tools", "settings", "about", "debug", "other"),
    "operation": ("scan", "app", "network", "protection", "update", "tool", "other"),
}
LIMITS = {"attempt": 65535, "duration_ms": 4294967295, "list": 99999, "http": 599,
          "received": 2**32-1, "expected": 2**32-1, "count": 1000000, "last": 2**40-1,
          "cpu": 100, "ram_mb": 1048576, "line": 2147483647, "missing": 65535}
EXTRA_ONLY = ("screen", "operation", "cpu", "ram_mb", "line")


def installation():
    if not getattr(sys, "frozen", False):
        return "source"
    import deployment
    return "installer" if deployment.installed_with_service() else "zip"


def fields(raw, kind="extra"):
    data = {}
    if not isinstance(raw, dict):
        return data
    if kind != "vpn" and raw.get("event") in ENUMS["event"]:
        for key, choices in ENUMS.items():
            if raw.get(key) in choices:
                data[key] = raw[key]
    for key, maximum in LIMITS.items():
        value = raw.get(key)
        if (data.get("event") or key in ("count", "last")) and type(value) is int and 0 <= value <= maximum:
            data[key] = value
    if kind != "extra":
        for key in EXTRA_ONLY:
            data.pop(key, None)
    if not data.get("count"):
        data.pop("count", None)
    if type(raw.get("time")) is int and data.get("last", 0) < raw["time"]:
        data.pop("last", None)
    return data


def extra(event, **details):
    return {"diagnostic": fields(dict(details, event=event))}


def emit(component, event, level=logging.WARNING, **details):
    from diag.log import get
    meta = extra(event, **details)
    get(component).log(level, "%s %s", TITLES[event], meta["diagnostic"], extra=meta)


def aggregate(rows):
    """Соседние одинаковые предупреждения в пределах 5 минут, без склейки разных сеансов."""
    out = []
    previous = freeze = None
    for row in rows:
        event = row.get("event", "")
        if event.startswith("PROCESS_"):
            freeze = None
        if event == "GUI_RECOVERED":
            old, freeze = freeze, None
            if old and row["time"] >= old["time"] and abs(
                    row["time"] - old["time"] - row.get("duration_ms", 0) / 1000) <= 2:
                old.update(row, time=old["time"], last=row["time"], result="ok")
                previous = None
                continue
        key = {k: v for k, v in row.items() if k not in ("time", "last", "count", "attempt", "duration_ms")}
        if (key == previous and row.get("event", "").startswith(("CORE_", "DB_"))
                and row["level"] == "WARNING" and 0 <= row["time"] - out[-1].get("last", out[-1]["time"]) <= 300):
            item = out[-1]
            item["count"] = min(1000000, item.get("count", 1) + row.get("count", 1))
            item["last"] = row.get("last", row["time"])
            for name in ("attempt", "duration_ms"):
                if name in row:
                    item[name] = max(item.get(name, 0), row[name])
        else:
            out.append(dict(row))
            if event == "GUI_FREEZE":
                freeze = out[-1]
        previous = key
    return out


def partition(rows, budget=900000):
    priorities = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 4, "DEBUG": 5}
    chosen, pending = [], []
    def rank(row):
        return min(3 if "event" in row else 5, priorities.get(row["level"], 5))
    for row in sorted(aggregate(rows), key=rank):
        size = len(json.dumps(row)) + 1
        if len(chosen) < 300 and size <= budget:
            chosen.append(row)
            budget -= size
        else:
            pending.append(row)
    return sorted(chosen, key=lambda e: e["time"]), pending


def exit_event(path, pid, now):
    """Только числовая отметка сторожа для нужного запуска."""
    try:
        with path.open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 65536))
            tail = stream.read(65536).decode("utf-8", "replace")
    except OSError:
        return None
    tail = tail.replace("\r\n", "\n")
    match = re.findall(rf"^--- сторож [\d: -]+: PID={pid} exit=(\d{{1,10}})$", tail, re.M)
    if not match:
        return None
    code = int(match[-1])
    event = "PROCESS_UNEXPECTED_EXIT"
    if code >= 2**32:
        return None
    session = tail.rsplit("--- запуск ", 1)[-1]
    if (re.match(rf"[\d: -]+ PID {pid} ", session) and "Windows fatal exception:" in session
            and code in (0xC0000005, 0xC000001D, 0xC00000FD, 0xC0000409)):
        event = "PROCESS_NATIVE_ERROR"
    return dict(time=now, component="crash", level="CRITICAL", event=event, code=code)
