"""Преобразование результатов брокера для пользовательских окон, без смены токена."""
from service import toolclient
import threading

_file_scan_lock = threading.Lock()


def _item(row, cls):
    item = cls(**row["item"])
    object.__setattr__(item, "broker_ref", row.get("ref", ""))
    object.__setattr__(item, "broker_error", row.get("access_error", ""))
    object.__setattr__(item, "broker_file_ref", row.get("file_ref", ""))
    object.__setattr__(item, "broker_suspicious_command", row.get("suspicious_command", False))
    return item


def driver_list():
    from scanner.drivers import DbEntry, Driver
    items = []
    for row in toolclient.run("drivers.list"):
        row = {**row, "item": dict(row["item"])}
        if row["item"].get("entry") is not None:
            entry = row["item"]["entry"]
            row["item"]["entry"] = DbEntry(**{**entry, "cves": tuple(entry.get("cves", ()))})
        items.append(_item(row, Driver))
    return items


def system_checks():
    from recovery.checks import CheckResults
    from recovery.policies import PolicyHit
    from recovery.system import Finding
    data = toolclient.run("checks.scan")
    return CheckResults(
        {key: [_item(row, Finding) for row in rows] for key, rows in data["findings"].items()},
        [_item(row, PolicyHit) for row in data["hits"]], data["policy_error"])


def reference(item) -> str:
    value = getattr(item, "broker_ref", "")
    if not value:
        raise PermissionError(getattr(item, "broker_error", "") or
                              "Нужна новая проверка через системное ядро")
    return value


def fix_finding(finding):
    from recovery import actions
    if getattr(finding, "broker_ref", "") and toolclient.available("checks.fix") and \
            (finding.fix or {}).get("hive") != "HKCU":
        return toolclient.run("checks.fix", ref=reference(finding))
    return actions.apply_fix(finding)


def unlock_hits(hits):
    from recovery import actions
    messages = []
    for hit in hits:
        if hit.hive == "HKLM" and getattr(hit, "broker_ref", "") and toolclient.available("checks.unlock"):
            messages.append(toolclient.run("checks.unlock", ref=reference(hit)))
        else:
            messages.append(actions.unlock_hits([hit]))
    return "\n".join(messages)


def unlock_names(names):
    from recovery import actions
    if not toolclient.available("checks.scan"):
        return actions.unlock_by_names(names)
    hits = [hit for hit in system_checks().hits if hit.restriction_name in set(names)]
    if not hits:
        raise ValueError("Выбранные ограничения не обнаружены")
    return unlock_hits(hits)


def process_list(*, wait_busy=0):
    from processmanager.system import ProcInfo, OWN_USER
    items = [_item(row, ProcInfo) for row in toolclient.run("process.list", wait_busy=wait_busy)]
    for item in items:
        item.own = bool(OWN_USER) and item.user == OWN_USER
    return items


def process_reference(pid: int, created: float | None = None):
    # PID не отправляется backend: выбираем только из выданной им описи.
    item = next((item for item in process_list() if item.pid == pid and
                 (created is None or abs(item.created - created) <= 0.001)), None)
    if item is None:
        raise ValueError("Процесс завершился или PID был использован повторно")
    return reference(item)


def process_action(action, item):
    return toolclient.run("process." + action, ref=process_reference(item.pid, item.created))


def memory_report(pid, name="", created=None):
    from processmanager import memdeep
    if not toolclient.available("process.memory"):
        return memdeep.inspect_process(pid, name)
    try:
        data = toolclient.run("process.memory", ref=process_reference(pid, created))
    except (OSError, ValueError) as error:
        return memdeep.MemoryReport(pid, name, error=str(error))
    return memory_from_data(data)


def memory_from_data(data):
    from processmanager import memdeep
    data = dict(data)
    data["regions"] = [memdeep.Region(**value) for value in data["regions"]]
    data["modules"] = [memdeep.Module(**value) for value in data["modules"]]
    return memdeep.MemoryReport(**data)


def process_batch(*, procs=None, maps=False, full=False, community=False, cancel=None, say=None):
    """Общий маршрут диспетчера, поиска внедрений и быстрой/полной проверки."""
    if cancel is not None and cancel.is_set():
        return {"items": [], "total": 0, "incomplete": True, "cancelled": True}
    items = process_list(wait_busy=5)
    if procs is not None:
        wanted = {(p.pid, p.created) for p in procs}
        items = [p for p in items if (p.pid, p.created) in wanted]
    refs = [p.broker_ref for p in items if p.broker_ref]
    if not refs:
        return {"items": [], "total": 0, "incomplete": False, "cancelled": False}
    plan = toolclient.run("process.plan", refs=refs, wait_busy=5)
    args = {} if maps else {"full": full, "community": community}
    return toolclient.run("process.memory_batch" if maps else "process.scan_batch",
                          ref=plan["ref"], cancel=cancel, output=say, wait_busy=5, **args)


def scan_denied_file(path, *, details=False):
    """GUI выбирает файл только своим FILE_READ_ATTRIBUTES handle, не строкой пути в IPC."""
    from service import winapi
    from scanner.engine import finding
    with _file_scan_lock:
        handle = winapi.open_file(str(path), 0x80, winapi.FILE_SHARE_READ, winapi.OPEN_EXISTING)
        try:
            item = toolclient.run("files.inspect", handle=handle, wait_busy=5)
            result = toolclient.run("files.scan", ref=item["ref"], wait_busy=5)
            return result if details else finding(result["reason"], result["sha256"])
        finally:
            winapi.close(handle)


def directory_scope(path=None, *, handle=None):
    from service import scopedfs as fs
    if handle is not None:
        return toolclient.run("scope.directory", handle=handle, wait_busy=5)["ref"]
    with fs.owned(fs.open_directory(path)) as handle:
        return toolclient.run("scope.directory", handle=handle, wait_busy=5)["ref"]


def release_scope(ref):
    try:
        toolclient.run("scope.release", ref=ref, wait_busy=5)
    except (OSError, ValueError):
        pass  # Lease дополнительно имеет ограниченный TTL и закрывается при остановке backend.


def scan_denied_directories(targets, *, cancel=None, say=None):
    plan = toolclient.run("files.walk_plan", targets=targets, wait_busy=5)
    return toolclient.run("files.walk", ref=plan["ref"], cancel=cancel, output=say, wait_busy=5)


def usb_scan(root, label="", cancel=None):
    from usbguard.scan import DriveReport, Finding
    scope = directory_scope(root)
    try:
        plan = toolclient.run("usb.plan", ref=scope, wait_busy=5)
        data = toolclient.run("usb.scan", ref=plan["ref"], cancel=cancel, wait_busy=5)
        return DriveReport(root, label, [_item(row, Finding) for row in data["items"]],
                           error="; ".join(data["errors"]))
    finally:
        release_scope(scope)


def usb_repair(findings):
    from pathlib import Path
    groups = {}
    for item in findings:
        if item.fix:
            groups.setdefault(Path(item.path).anchor, []).append(item)
    done, errors = 0, []
    for root, items in groups.items():
        scope = directory_scope(root)
        try:
            targets = [{"parts": list(Path(item.path).relative_to(root).parts), "action": item.fix,
                        "directory": item.kind == "hidden_folder"} for item in items]
            plan = toolclient.run("usb.request_plan", ref=scope, targets=targets, wait_busy=5)
            result = toolclient.run("usb.repair", ref=plan["ref"], wait_busy=5)
            done += result["done"]
            errors.extend(result["errors"])
        except (OSError, ValueError) as error:
            errors.append(str(error))
        finally:
            release_scope(scope)
    return done, errors


def usb_vaccinate(root):
    scope = directory_scope(root)
    try:
        plan = toolclient.run("usb.vaccine_plan", ref=scope, wait_busy=5)
        result = toolclient.run("usb.repair", ref=plan["ref"], wait_busy=5)
        if result["errors"]:
            raise OSError("; ".join(result["errors"]))
        return bool(result["done"])
    finally:
        release_scope(scope)


def restore_vss(paths):
    from pathlib import Path
    from service import winapi
    from contextlib import ExitStack
    scopes = {}
    try:
        with ExitStack() as handles:
            targets = []
            for raw in paths:
                path = Path(raw)
                parent = str(path.parent)
                if parent not in scopes:
                    scopes[parent] = directory_scope(parent)
                try:
                    handle = winapi.open_file(str(path), 0x20080, 7, winapi.OPEN_EXISTING)
                except FileNotFoundError:
                    targets.append({"ref": scopes[parent], "name": path.name})
                else:
                    handles.callback(winapi.close, handle)
                    targets.append({"ref": scopes[parent], "handle": handle})
            plan = toolclient.run("vss.plan", targets=targets, wait_busy=5)
            return toolclient.run("vss.restore", ref=plan["ref"], wait_busy=5)
    finally:
        for ref in scopes.values():
            release_scope(ref)


def legacy_undo(ids, records, *, local=False):
    from recovery import journal
    from service import winapi
    handle = None
    try:
        args = {"ids": ids, "wait_busy": 5}
        if local:
            handle = winapi.open_file(str(journal.JOURNAL_FILE), winapi.GENERIC_READ, 7, winapi.OPEN_EXISTING)
            args["handle"] = handle
        plan = toolclient.run("journal.legacy_plan", **args)
        result = toolclient.run("journal.legacy_undo", ref=plan["ref"], wait_busy=5)
        if local and result["local_undone"]:
            winapi.close(handle)
            handle = None  # Освободить файл GUI до его атомарной перезаписи своей отметкой.
            journal.mark_undone(result["local_undone"], records)
        return result
    finally:
        winapi.close(handle)


def verify_local_journal(ids):
    from recovery import journal
    from service import winapi
    from service.scopedfs import owned
    with owned(winapi.open_file(str(journal.JOURNAL_FILE), winapi.GENERIC_READ, 7, winapi.OPEN_EXISTING)) as handle:
        result = toolclient.run("journal.verify_local", ids=ids, handle=handle, wait_busy=5)
    return {row["id"]: row["digest"] for row in result["verified"]}


def autoruns_list():
    from autoruns.model import Entry
    data = toolclient.run("autoruns.list")
    return [_item(row, Entry) for row in data["items"]], data["notes"]


def merge_autoruns(local_items, machine):
    local = {item.key: item for item in local_items}
    merged = []
    for item in machine:
        original = local.get(item.key)
        # Исходный GUI уже прочитал эти данные своим токеном.
        if original is not None and original.exe == item.exe and original.enabled == item.enabled:
            for attribute in ("broker_ref", "broker_file_ref", "broker_error", "broker_suspicious_command"):
                setattr(original, attribute, getattr(item, attribute))
            item = original
        merged.append(item)
    keys = {item.key for item in machine}
    return [item for item in local_items if item.key not in keys] + merged


def disable_autorun(entry):
    from autoruns import actions
    if getattr(entry, "broker_ref", "") and toolclient.available("autoruns.disable"):
        return toolclient.run("autoruns.disable", ref=reference(entry))
    return actions.remediate(entry)


def quarantine_autorun(entry):
    from autoruns import actions
    ref = getattr(entry, "broker_file_ref", "")
    if ref and toolclient.available("autoruns.quarantine"):
        return toolclient.run("autoruns.quarantine", ref=ref)
    return actions.quarantine_target(entry)  # Только исходные права/переданный user handle.


def attach_extension_policies(items):
    from toolbox.extensions import Extension
    for row in toolclient.run("extensions.list"):
        key = ("HKLM", row["key"], row["value_name"])
        matches = [item for item in items if key in item.registry or row["ext_id"] and
                   item.ext_id == row["ext_id"] and item.browser.startswith(row["browser"])]
        if not matches:
            item = Extension(row["browser"], "—", row["ext_id"] or "policy:" + row["ref"][:8],
                             name="Машинная политика расширения", forced=True,
                             source="машинный реестр", enabled=False)
            items.append(item)
            matches = [item]
        for item in matches:
            if key not in item.registry:
                item.registry.append(key)
            item.forced = True
            refs = getattr(item, "broker_registry_refs", {})
            refs[key] = row["ref"]
            item.broker_registry_refs = refs
    return items
