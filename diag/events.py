"""Коды диагностики. Никаких свободных строк из журналов и исключений."""
import json
import logging
import re
import sys

GUI_WARNING_MS = 2000
GUI_EVENTS = ("GUI_FREEZE", "GUI_RECOVERED")
EVENT_LIMITS = {"essential": 900, "extra": 1200, "vpn": 600, "crash": 800}
MAX_EVENT_BYTES = 4096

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
    "GUI_RECOVERED": "Интерфейс восстановился после задержки",
    "PROCESS_UNEXPECTED_EXIT": "Нештатное завершение",
    "PROCESS_PYTHON_ERROR": "Исключение Python",
    "PROCESS_NATIVE_ERROR": "Нативная ошибка",
    "PROCESS_EXIT": "Штатное завершение",
    "PROCESS_SETUP_EXIT": "Закрытие при установке",
    "ALERT_CREDENTIALS": "Защита учётных данных",
    "ALERT_FILE": "Сработала файловая защита",
    "ALERT_LAUNCH": "Сработал контроль запуска",
    "ALERT_MEMORY": "Возможное внедрение кода",
    "ALERT_PROTECTION": "Срабатывание защиты",
    "ALERT_RANSOMWARE": "Защита от шифровальщиков",
    "ALERT_SCRIPT": "Обнаружен опасный скрипт",
    "APP_ACTIVITY": "Действие программы",
    "APP_ERROR": "Ошибка программы без уточнения",
    "APP_EXCEPTION": "Исключение при выполнении",
    "APP_START": "Запуск программы",
    "APP_WARNING": "Предупреждение программы",
    "COMMAND_FAILED": "Ошибка дочернего процесса",
    "DIALOG_ERROR": "Сообщение об ошибке в интерфейсе",
    "ERROR_CONTEXT": "События перед ошибкой",
    "FEATURE_FAILED": "Ошибка проверки функции",
    "FEATURE_STEP": "Этап проверки функции",
    "RESOURCE_SAMPLE": "Замер нагрузки",
    "UI_EVENT": "Событие главного окна"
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
ENUMS["disk"] = (
    "ssd", "hdd", "mixed", "other",
)
ENUMS["gpu"] = (
    "intel", "amd", "nvidia", "other", "mixed",
)
ENUMS["stage"] = (
    "startup", "update", "core", "scan", "monitor", "ui", "command", "shutdown", "runtime", "diagnostics",
)
ENUMS["module"] = (
    "gui", "log", "events", "crash", "resources", "features", "proc", "protection", "scanner", "updater",
    "core_status", "delivery", "service", "archive_user", "archive_install", "archive_wizard", "main", "settings",
    "pages", "network", "worker", "scan", "client", "monitor", "feeds_mirror",
)
ENUMS["function"] = (
    "add_event", "_on_stealer_event", "_on_ransom_burst", "_on_decoy_alarm", "_on_amsi_event",
    "_on_memwatch_event", "_on_launch_event", "_on_pslog_event", "_on_service_event", "on_monitor_event",
    "_compare", "hooked", "_loop", "emit", "setup", "work", "main", "run", "start", "stop", "_run",
    "_protect_configuration", "_on_update_done", "_update_done", "update", "update_all", "_check_previous",
    "_on_scan_done", "_on_scan_error", "excepthook", "_excepthook", "_thread_hook", "_freeze_watch", "_worker",
    "_download", "_fetch", "closeEvent", "install", "remove", "_on_guard_status", "_on_service_status_ready",
    "_on_error", "_on_status", "_on_update_error", "_on_update_progress", "_on_scan_finished",
    "_thread_excepthook", "_check_previous_session", "begin", "error", "step", "_watch", "handler", "popen_init",
    "_check", "finish",
)
ENUMS["feature"] = (
    "app.start", "home.quick_scan", "db.update", "scan.file", "scan.folder", "analyzer.decompile",
    "protect.realtime", "protect.full_scan", "protect.threat_actions", "protect.schedule", "protect.decoys",
    "net.monitor", "net.block", "journal.undo", "journal.quarantine", "journal.whitelist", "settings.change",
    "debug.bench", "win.autoruns", "win.process_manager", "win.memory", "win.injection", "win.recovery", "win.usb",
    "win.drivers", "win.extensions", "win.link", "win.password", "win.false_positives", "win.resource_report",
)
LIMITS.update({
    "children": 65535, "cores": 4096, "e_threads": 8192, "p_threads": 8192, "threads": 8192,
    "ram_gb": 16384, "site_line": 2147483647, "system_cpu": 100, "system_ram": 100, "tree_mb": 1048576,
})
CPU_MODEL = re.compile(
    r"(?:Intel(?:-(?:i[3579]-[0-9]{3,5}[A-Z]{0,3}[0-9]?|Ultra-[3579]-[0-9]{3}[A-Z]{0,2}))?"
    r"|AMD(?:-Ryzen-[3579]-[0-9]{4}[A-Z]{0,2}(?:3D)?)?|other)")
EXTRA_ONLY = ("screen", "operation", "cpu", "ram_mb", "line", "cpu_model", "gpu", "disk",
              "cores", "threads", "e_threads", "p_threads", "ram_gb", "system_cpu", "system_ram",
              "tree_mb", "children", "before")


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
    if data.get("event") and kind == "extra":
        model = raw.get("cpu_model")
        if isinstance(model, str) and CPU_MODEL.fullmatch(model):
            data["cpu_model"] = model
        before = raw.get("before")
        if (data["event"] == "ERROR_CONTEXT" and isinstance(before, list) and 1 <= len(before) <= 5
                and all(isinstance(item, str) and item in TITLES for item in before)):
            data["before"] = before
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
    get(component).log(level, "%s %s", TITLES[event], meta["diagnostic"], extra=meta, stacklevel=2)


def local_only(row):
    """Записи из прежних журналов и очередей, которые теперь остаются в app.log."""
    event = row.get("event")
    if event in GUI_EVENTS:
        return (row.get("level") in ("DEBUG", "INFO") or row.get("severity") == "delay"
                or row.get("duration_ms", GUI_WARNING_MS) < GUI_WARNING_MS)
    return (event == "APP_ACTIVITY" and row.get("level") == "DEBUG"
            and row.get("component") == "app" and row.get("module") == "protection")


def merge_freezes(rows):
    """Одна запись на паузу в пределах выбранного интервала и сеанса."""
    out = []
    index = None
    for row in rows:
        event = row.get("event", "")
        if event == "APP_START" or event.startswith("PROCESS_"):
            index = None
        if event not in GUI_EVENTS:
            out.append(row)
            continue
        # Первая отметка может быть сделана уже через 2, 5 или 15 с.
        # Сравниваем прирост длительности и разность целочисленных меток времени.
        end = row.get("last", row["time"])
        if index is not None:
            freeze = out[index]
            delta = end - freeze.get("last", freeze["time"])
            elapsed = row.get("duration_ms", 0) - freeze.get("duration_ms", 0)
            if delta >= 0 and elapsed >= 0 and abs(delta * 1000 - elapsed) <= 1100:
                if freeze["level"] == row["level"]:
                    freeze.update(row, time=freeze["time"], last=end)
                    if event == "GUI_RECOVERED":
                        freeze["result"] = "ok"
                        index = None
                    continue
                # ERROR_CONTEXT должен видеть события между WARNING и первым ERROR.
                del out[index]
        out.append(dict(row))
        index = len(out) - 1 if event == "GUI_FREEZE" else None
    return out


def aggregate(rows):
    """Соседние одинаковые предупреждения в пределах 5 минут, без склейки разных сеансов."""
    out = []
    previous = None
    for row in merge_freezes(rows):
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
        previous = key
    return out


def partition(rows, *, kind, budget=None):
    """Лимит сетевой сводки после объединения повторов. Остаток — в порядке приоритета."""
    limit = EVENT_LIMITS[kind]
    if budget is None:
        budget = limit * (MAX_EVENT_BYTES + 1)  # JSON и перевод строки
    priorities = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 4, "DEBUG": 5}
    chosen, pending = [], []
    def rank(row):
        routine = row.get("event") in (None, "APP_ACTIVITY", "FEATURE_STEP", "UI_EVENT")
        if row.get("event") in ("ERROR_CONTEXT", "RESOURCE_SAMPLE"):
            return 2
        return min(5 if routine else 3, priorities.get(row["level"], 5))

    for row in sorted(aggregate(rows), key=rank):
        if len(chosen) < limit:
            size = len(json.dumps(row)) + 1
            if size <= budget:
                chosen.append(row)
                budget -= size
                continue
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
