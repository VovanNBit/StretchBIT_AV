"""Машинные политики расширений: найденные записи через ядро без повторного UAC."""
import copy
import re

OPERATIONS = frozenset({"extensions.list", "extensions.remove"})
REFERENCED = frozenset({"extensions.remove"})


def snapshot(path):
    import winreg
    from service.toolops import _machine_key
    _machine_key(path)
    values = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        children, count, _ = winreg.QueryInfoKey(key)
        for index in range(count):
            name, value, kind = winreg.EnumValue(key, index)
            if isinstance(value, bytes):
                value = {"binary": value.hex()}
            values[name] = {"value": value, "kind": kind}
    return {"children": children, "values": values}


def collect():
    from toolbox import extensions
    found = []
    for ext_id, entries in extensions.registry_entries().items():
        for hive, key, name, _what, browser, _url in entries:
            if hive != "HKLM":
                continue
            safe_id = ext_id if re.fullmatch(r"[a-p]{32}", ext_id) else ""
            # Firefox policy values can be URLs containing credentials: no raw value in the view.
            found.append({"key": key, "value_name": name, "browser": browser, "ext_id": safe_id,
                          "name": safe_id or "политика расширения"})
    return found


def run(operations, job):
    from recovery import journal
    if job.action == "extensions.list":
        operations.catalog.clear(job.owner, "extension")
        rows = []
        for item in collect()[:1024]:
            try:
                stamp = snapshot(item["key"])
                ref = operations.catalog.issue(job.owner, "extension", item, stamp)
            except (OSError, ValueError):
                continue
            public_key, public_name = item["key"], item["value_name"]
            fixed_policy = public_key.endswith(("ExtensionInstallForcelist", r"Firefox\Extensions\Install"))
            if not job.admin and (not item["ext_id"] and not fixed_policy or
                                  public_name and not re.fullmatch(r"[0-9]{1,10}", public_name)):
                public_key, public_name = "@broker:" + ref, ""
            rows.append({"browser": item["browser"], "ext_id": item["ext_id"], "ref": ref,
                         "key": public_key, "value_name": public_name})
        return rows
    item = operations.catalog.get(job.owner, "extension", job.request["ref"])
    current = snapshot(item.value["key"])
    if current != item.stamp or item.value not in collect():
        raise ValueError("Политика расширения изменилась; повторите поиск")
    if not item.value["value_name"] and current["children"]:
        raise PermissionError("В ключе появились вложенные данные; рекурсивное удаление запрещено")
    operations.catalog.get(job.owner, "extension", job.request["ref"], consume=True)
    import winreg
    key, name = item.value["key"], item.value["value_name"]
    expected = copy.deepcopy(current)
    if name:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.DeleteValue(handle, name)
        expected["values"].pop(name)
        after = snapshot(key)
    else:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key)
        expected = None
        after = missing_or_snapshot(key)
    if after != expected:
        raise OSError("Политика одновременно изменилась; автоматический откат не создан")
    journal.log_action(f"Удалена машинная политика расширения ({item.value['browser']})", "tool.extension",
                       {"tool_owner": job.owner[0], "tool_admin_undo": True,
                        "key": key, "value_name": name, "before": current, "after": expected})
    return "Машинная запись расширения удалена; её откат сохранён в журнале ядра"


def missing_or_snapshot(key):
    import winreg
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 8, winreg.KEY_READ):
            pass
    except FileNotFoundError:
        return None
    return snapshot(key)


def undo(data):
    import winreg
    from service.toolops import _machine_key
    key = data["key"]
    if missing_or_snapshot(key) != data["after"]:
        raise ValueError("Политика расширения изменилась после удаления; откат отменён")
    _machine_key(key if data["after"] is not None else key.rsplit("\\", 1)[0])
    values = data["before"]["values"]
    if data["value_name"]:
        values = {data["value_name"]: values[data["value_name"]]}
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE) as handle:
        for name, node in values.items():
            value = node["value"]
            if isinstance(value, dict) and set(value) == {"binary"}:
                value = bytes.fromhex(value["binary"])
            winreg.SetValueEx(handle, name, 0, node["kind"], value)
    return "Машинная политика расширения восстановлена без перезаписи чужих изменений"
