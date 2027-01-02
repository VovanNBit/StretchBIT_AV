"""Публичные поля схемы v3. Ни одной строки из сообщения, CIM или стека целиком."""
import logging
import re

from diag import events

ALERTS = {
    "_on_stealer_event": "ALERT_CREDENTIALS",
    "_on_ransom_burst": "ALERT_RANSOMWARE",
    "_on_decoy_alarm": "ALERT_RANSOMWARE",
    "_on_amsi_event": "ALERT_SCRIPT",
    "_on_pslog_event": "ALERT_SCRIPT",
    "_on_memwatch_event": "ALERT_MEMORY",
    "_on_launch_event": "ALERT_LAUNCH",
    "on_monitor_event": "ALERT_FILE",
    "_on_service_event": "ALERT_FILE",
}


def ui_event(level, frame):
    code = {"error": "APP_ERROR", "warning": "APP_WARNING"}.get(level, "UI_EVENT")
    if level in ("threat", "suspicious"):
        code = ALERTS.get(frame.f_code.co_name, "ALERT_PROTECTION")
    return events.extra(code, stage="monitor" if code.startswith("ALERT_") else "ui")


def describe(record):
    component = record.name.removeprefix("sbit.").split(".", 1)[0]
    if component == "vpn":
        return {}
    raw = events.fields(getattr(record, "diagnostic", {}))
    if record.levelno >= logging.ERROR:
        code = {"proc": "COMMAND_FAILED", "ui": "DIALOG_ERROR"}.get(component, "APP_ERROR")
        if record.module == "features" and record.funcName in ("error", "_compare"):
            code = "FEATURE_FAILED"
        elif record.exc_info and code == "APP_ERROR":
            code = "APP_EXCEPTION"
    elif record.levelno >= logging.WARNING:
        code = "APP_WARNING"
    elif record.module == "features":
        code = "FEATURE_STEP"
    else:
        code = "APP_ACTIVITY"
    event = raw.setdefault("event", code)
    stage = {"DB": "update", "CORE": "core", "GUI": "ui", "ALERT": "monitor",
             "RESOURCE": "diagnostics", "FEATURE": "diagnostics", "COMMAND": "command",
             "DIALOG": "ui"}.get(event.split("_")[0])
    raw.setdefault("stage", stage or {"updater": "update", "scanner": "scan", "service": "core",
                                      "qt": "ui", "proc": "command"}.get(component, "runtime"))
    raw.update(module=record.module, function=record.funcName)
    if raw.get("feature"):
        area = raw["feature"].partition(".")[0]
        raw["stage"] = {"app": "startup", "db": "update", "scan": "scan", "protect": "monitor",
                        "home": "scan", "analyzer": "scan"}.get(area, "ui")
    if record.levelno >= logging.ERROR:
        raw["site_line"] = record.lineno
        tb = record.exc_info[2] if record.exc_info else None
        while tb:
            frame = tb.tb_frame
            module = frame.f_globals.get("__name__", "").rsplit(".", 1)[-1]
            if module in events.ENUMS["module"] and frame.f_code.co_name in events.ENUMS["function"]:
                raw.update(module=module, function=frame.f_code.co_name, site_line=tb.tb_lineno)
            tb = tb.tb_next
        if record.exc_info:
            exc = record.exc_info[1]
            for cls, reason in ((PermissionError, "access"), (TimeoutError, "timeout"),
                                (FileNotFoundError, "missing"), (ConnectionError, "network")):
                if isinstance(exc, cls):
                    raw.setdefault("reason", reason)
                    break
    return events.fields(raw)


def _items(data, key):
    value = data.get(key)
    return [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, dict)]


def _model(name):
    name = str(name).upper()
    if "INTEL" in name:
        match = re.search(r"\b(?:I[3579]-\d{3,5}[A-Z]{0,3}\d?|ULTRA [3579] \d{3}[A-Z]{0,2})\b", name)
        return "Intel " + match[0].replace("ULTRA", "Ultra").replace("I", "i") if match else "Intel"
    if "AMD" in name:
        match = re.search(r"\bRYZEN [3579] \d{4}[A-Z]{0,2}(?:3D)?\b", name)
        return "AMD " + match[0].replace("RYZEN", "Ryzen") if match else "AMD"
    return "other"


def hardware():
    """Только ранее полученный снимок. Никаких запросов к ОС при отправке."""
    from diag import specs
    data = specs.cached()
    if not isinstance(data, dict):
        return {}
    out = {}
    cpus = _items(data, "cpu")
    if cpus:
        out["cpu_model"] = _model(cpus[0].get("Name")).replace(" ", "-")
        for key, field in (("NumberOfCores", "cores"), ("NumberOfLogicalProcessors", "threads")):
            values = [cpu.get(key) for cpu in cpus]
            if all(type(n) is int and n > 0 for n in values):
                out[field] = sum(values)
    for item in _items(data, "computer"):
        size = item.get("ram_bytes")
        if type(size) is int and 0 < size <= 2**44:
            out["ram_gb"] = max(1, round(size / 2**30))
    for key, attribute, tags, field in (("disks", "MediaType", ("ssd", "hdd"), "disk"),
                                       ("gpu", "Name", ("nvidia", "amd", "intel"), "gpu")):
        values = {next((tag for tag in tags if tag in str(row.get(attribute)).lower()), "other")
                  for row in _items(data, key)}
        if values:
            out[field] = "mixed" if len(values) > 1 else values.pop()
    for field in ("e_threads", "p_threads"):
        out[field] = data.get(field)
    clean = events.fields(dict(out, event="RESOURCE_SAMPLE"))
    clean.pop("event")
    return clean


def extended(rows, since, until):
    """Отмечаем место ошибки в расширенной хронологии, без повтора самой ошибки."""
    prior = []
    # Сначала границы согласия, затем объединение порогов одной задержки.
    # При переходе в ERROR её прежнее WARNING не должно остаться в расширенной сводке.
    for row in events.merge_freezes(r for r in rows if since <= r["time"] < until):
        code = row.get("event")
        if code == "APP_START":
            prior.clear()
        if row["level"] in ("ERROR", "CRITICAL"):
            if prior and code:
                yield dict(time=row["time"], level="WARNING", component=row["component"],
                           event="ERROR_CONTEXT", before=prior[-5:], stage=row.get("stage", "runtime"))
            prior.clear()
        else:
            yield row
            if code and code != "APP_ACTIVITY" and (not prior or prior[-1] != code):
                prior.append(code)
