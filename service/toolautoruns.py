"""Машинный автозапуск: выбирать только найденные backend записи, не команду GUI."""
import os
import sys
from dataclasses import asdict

OPERATIONS = frozenset({"autoruns.list", "autoruns.disable", "autoruns.quarantine"})
REFERENCED = frozenset({"autoruns.disable", "autoruns.quarantine"})


def collect():
    from autoruns import scanner
    rows = [item for item in scanner.collect_registry() if item.extra.get("hive") == "HKLM"]
    rows += scanner.collect_services()
    tasks, notes = scanner.collect_tasks()
    from service import toolstartup
    try:
        rows += toolstartup.collect()
    except (OSError, ValueError) as error:
        notes.append(f"Общая автозагрузка недоступна: {error}")
    return rows + tasks, notes


def identity(entry):
    return {key: getattr(entry, key) for key in ("kind", "name", "location", "command", "exe", "enabled", "extra")}


def fix_for(entry):
    if entry.kind == "run":
        from autoruns.scanner import RUN_KEYS
        extra = entry.extra
        if (extra["hive"], extra["path"]) not in RUN_KEYS or extra["hive"] != "HKLM":
            raise PermissionError("Это не машинный ключ Run из каталога")
        return {"op": "reg_delete", "hive": "HKLM", "path": extra["path"], "name": extra["value"]}
    if entry.kind == "service":
        return {"op": "service_mode", "name": entry.extra["service"], "mode": "disabled",
                "prev": entry.extra["start_mode"]}
    if entry.kind == "task":
        return {"op": "task_enabled", "name": entry.extra["task"], "enable": False}
    if entry.kind == "startup":
        return {"op": "startup_move", "path": entry.extra["file"]}
    raise PermissionError("Этот механизм автозапуска изменяется только в пользовательском контексте")


def allowed(entry):
    from autoruns import actions, scanner
    from scanner import signature
    from service.toolops import _trusted_path
    import ownproc
    if entry.exe and ownproc.is_own_file(entry.exe):
        raise PermissionError("Файлы и автозапуск защищённой копии StretchBIT не отключаются этим инструментом")
    if entry.exe and os.path.normcase(os.path.abspath(entry.exe)) == os.path.normcase(os.path.abspath(sys.executable)):
        raise PermissionError("Нельзя отключать собственное ядро или автозапуск StretchBIT")
    if entry.extra.get("service", "").lower().startswith("stretchbitservice") or \
            entry.extra.get("task", "").lower().lstrip("\\").startswith("stretchbit-archive-"):
        raise PermissionError("Нельзя отключать собственное ядро StretchBIT")
    entry.assessed = True
    from pathlib import Path
    if entry.exe and entry.kind in ("service", "task"):
        try:
            _trusted_path(Path(entry.exe), file_leaf=True)
        except OSError:
            entry.sig_status = "unavailable"
        else:
            entry.sig_status = signature.inspect_signature(entry.exe).status
    entry.level = "suspicious" if scanner.SUSPICIOUS_CMD.search(entry.command) else "normal"
    permitted, reason = actions.can_remediate(entry)
    if not permitted:
        raise PermissionError(reason)


def run(operations, job):
    from service.toolops import _state
    from autoruns import actions
    from recovery import journal
    from service import toolfiles
    if job.action == "autoruns.quarantine":
        return toolfiles.quarantine(operations, job)
    if job.action == "autoruns.list":
        operations.catalog.clear(job.owner, "autorun")
        operations.catalog.clear(job.owner, "autorun-file")
        items, notes = collect()
        result = []
        for entry in items[:2048]:
            ref, file_ref, error = "", "", ""
            try:
                allowed(entry)
                state = _state(fix_for(entry))
                if entry.enabled:
                    ref = operations.catalog.issue(job.owner, "autorun", identity(entry), state)
            except (OSError, ValueError) as exc:
                error = ("Не удалось безопасно подготовить задачу" if entry.kind == "task" and not job.admin
                         else str(exc))
            if entry.exe:
                try:
                    file_ref = toolfiles.select(operations, job, entry)
                except (OSError, ValueError):
                    pass  # Файл может обрабатываться исходным user через существующий handle API.
            view = asdict(entry)
            if not job.admin:
                view["command"] = entry.exe + " [аргументы машинного автозапуска скрыты]"
            from autoruns.scanner import SUSPICIOUS_CMD
            result.append({"item": view, "ref": ref, "file_ref": file_ref, "access_error": error,
                           "suspicious_command": bool(SUSPICIOUS_CMD.search(entry.command))})
        return {"items": result, "notes": notes}
    item = operations.catalog.get(job.owner, "autorun", job.request["ref"], consume=True)
    fresh = next((value for value in collect()[0] if identity(value) == item.value), None)
    if fresh is None:
        raise ValueError("Запись автозапуска изменилась; обновите список")
    allowed(fresh)
    fix = fix_for(fresh)
    if _state(fix) != item.stamp:
        raise ValueError("Определение автозапуска изменилось; повторите проверку")
    if fresh.kind == "startup":
        from service.toolstartup import disable
        return disable(job, item)
    with journal.capture() as records:
        message = actions.remediate(fresh)
    journal.log_action(message.splitlines()[0], "tool.recovery",
                       {"tool_owner": job.owner[0], "tool_admin_undo": True,
                        "fix": fix, "after": _state(fix), "records": records, "entry_key": fresh.key})
    return message
