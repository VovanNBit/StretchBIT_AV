"""Совместимые старые откаты: подпись + явные адаптеры, не запуск обработчика по словарю GUI."""
import copy
import json
import os
import re
from collections.abc import Callable
from pathlib import Path

from service import scopedfs as fs, winapi
from service.toolpermissions import NeedAdmin

OPERATIONS = frozenset({"journal.legacy_plan", "journal.legacy_undo", "journal.verify_local"})
REFERENCED = frozenset({"journal.legacy_undo"})
SUPPORTED = frozenset({"reg_set", "reg_restore", "reg_restore_many", "service_start", "service_mode",
                       "driver_enable", "task_enable", "task_enabled", "firewall_remove", "firewall_restore",
                       "pslog_policy_restore", "hosts_restore"})


def prepare(row):
    """Возвращает только проверяемый снимок. Любой неизвестный op/цель — отказ, даже с подписью."""
    from service.toolops import _digest, _machine_key, _state, _service_state, _trusted_path, _trusted_file
    from recovery import registry, policies, checks
    from autoruns.scanner import RUN_KEYS
    op, data = row["op"], row["data"]
    if op not in SUPPORTED:
        raise PermissionError("Для старого действия нет безопасного адаптера: " + str(op))
    if op in ("reg_set", "reg_restore", "reg_restore_many"):
        nodes = data["items"] if op == "reg_restore_many" else [data]
        if not 1 <= len(nodes) <= 128:
            raise ValueError("Слишком большой старый откат реестра")
        allowed = {(key.casefold(), r.name.casefold()): r.default for r in policies.CATALOG for key in r.keys}
        allowed.update({(key.casefold(), name.casefold()): None for key, name, *_ in checks.UPDATE_POLICIES})
        allowed[(checks.WINHTTP_KEY.casefold(), "winhttpsettings")] = None
        states = []
        for node in nodes:
            if node["hive"] != "HKLM":
                raise PermissionError("Личный реестр старой записи изменяется только исходным GUI")
            path, name = node["path"], node["value"] if op == "reg_set" else node["name"]
            _machine_key(path)
            current = registry.read_value("HKLM", path, name)
            if op == "reg_set":
                if ("HKLM", path) not in RUN_KEYS or current[0] or node["type"] not in (1, 2) or \
                        not isinstance(node["data"], str) or len(node["data"]) > 32768 or "\0" in node["data"]:
                    raise PermissionError("Возврат Run разрешён только в отсутствующее известное значение")
            else:
                pair = (path.casefold(), name.casefold())
                if pair not in allowed and path.casefold() != checks.FW_RULES.casefold():
                    raise PermissionError("Старый откат не относится к фиксированному каталогу исправлений")
                if current[0] and (allowed.get(pair) is None or current[1] != allowed[pair] or current[2] != 4):
                    raise ValueError("Значение изменилось после старого исправления")
                if type(node["existed"]) is not bool or node["existed"] and node["type"] not in (1, 2, 3, 4, 7, 11):
                    raise ValueError("Неверный тип старого значения")
            states.append(current)
        return _digest(states)
    if op in ("service_start", "service_mode", "driver_enable"):
        name = data["service"] if op == "driver_enable" else data["name"]
        if name.casefold().startswith("stretchbit"):
            raise PermissionError("Собственный backend не изменяется старым откатом")
        state = _service_state(name)
        if state["Start"] != 4:
            raise ValueError("Служба уже не отключена: старый откат не перезаписывает её новый режим")
        if op == "driver_enable":
            if type(data["start"]) is not int or data["start"] not in range(4) or state["Type"] not in (1, 2, 8):
                raise ValueError("Неверный прежний режим драйвера")
        elif data["mode"] not in ("auto", "delayed-auto", "demand"):
            raise ValueError("Неверный прежний режим службы")
        from processmanager.origin import command_exe
        from scanner.drivers import resolve_path
        executable = Path(resolve_path(command_exe(state["ImagePath"])))
        _trusted_path(executable, file_leaf=True)
        with fs.owned(winapi.open_file(str(executable), fs.READ, 1, winapi.OPEN_EXISTING)) as handle:
            image = fs.stamp(handle)
        # svchost может загрузить DLL из отдельного параметра: такую старую неполную
        # запись не превращать в запуск неизвестного нового кода SYSTEM.
        if executable.name.casefold() == "svchost.exe":
            raise PermissionError("Для старой svchost-службы нет сохранённой идентичности ServiceDll")
        return _digest([state, image])
    if op in ("task_enable", "task_enabled"):
        name = data["name"]
        if op == "task_enabled" and type(data["enable"]) is not bool:
            raise ValueError("Неверное состояние задачи")
        stamp = _state({"op": "task_enabled", "name": name})
        from service.toolops import _command
        import xml.etree.ElementTree as ET
        xml = ET.fromstring(_command(["schtasks.exe", "/Query", "/TN", name, "/XML"]))
        enabled = xml.find(".//{*}Enabled")
        if enabled is None or (enabled.text or "").strip().lower() not in ("true", "false"):
            raise ValueError("Не подтверждено состояние старой задачи")
        expected = False if op == "task_enable" else not data["enable"]
        if ((enabled.text or "").strip().lower() == "true") != expected:
            raise ValueError("Состояние задачи уже изменено")
        return stamp
    if op.startswith("firewall_"):
        from networkmonitor import firewall
        nodes = [{"name": n} for n in data["names"]] if op == "firewall_remove" else data["rules"]
        if not 1 <= len(nodes) <= 16:
            raise ValueError("Неверный набор правил брандмауэра")
        _machine_key(firewall.RULES_KEY)
        states = []
        for node in nodes:
            if not re.fullmatch(r"(?:sbit|myav)-[0-9a-f]{12}", node["name"], re.IGNORECASE):
                raise PermissionError("Старый откат затрагивает только собственные именованные правила")
            current = registry.read_value("HKLM", firewall.RULES_KEY, node["name"])
            if op == "firewall_remove":
                if not current[0] or not isinstance(current[1], str):
                    raise ValueError("Старая блокировка уже отсутствует")
                fields = dict(part.split("=", 1) for part in current[1].split("|") if "=" in part)
                target = str(data["target"])
                addresses = fields.get("RA4", "") + "," + fields.get("RA6", "")
                if fields.get("App", "").casefold() != target.casefold() and \
                        target not in [part.split("/")[0] for part in addresses.split(",")]:
                    raise ValueError("Старое правило теперь относится к другой цели")
            if op == "firewall_restore":
                if current[0] or node["direction"] not in ("Inbound", "Outbound"):
                    raise ValueError("Правило уже существует или имеет неизвестное направление")
                if not isinstance(node["target"], str) or "\0" in node["target"] or len(node["target"]) > 32768 or \
                        not isinstance(node["title"], str) or len(node["title"]) > 1024 or "\0" in node["title"]:
                    raise ValueError("Неверная цель правила")
            states.append(current)
        return _digest(states)
    if op == "pslog_policy_restore":
        from scanner.pslog import POLICY_KEYS
        if not isinstance(data["old"], dict) or set(data["old"]) - set(POLICY_KEYS) or \
                any(value not in (None, 0, 1) for value in data["old"].values()):
            raise ValueError("Неверная старая политика PowerShell")
        states = []
        for path in data["old"]:
            _machine_key(path)
            current = registry.read_value("HKLM", path, "EnableScriptBlockLogging")
            if current != (True, 1, 4):
                raise ValueError("Политика PowerShell уже изменена")
            states.append(current)
        return _digest(states)
    if op == "hosts_restore":
        from recovery import journal, system
        backup = Path(data["backup"])
        if not backup.is_relative_to(journal.BACKUP_DIR):
            raise PermissionError("Старая копия hosts вне защищённого журнала")
        _trusted_file(backup)
        _trusted_file(system.HOSTS_FILE)
        old, now = backup.read_bytes(), system.HOSTS_FILE.read_bytes()
        if len(old) > 1024 * 1024:
            raise ValueError("Слишком большая копия hosts")
        lines = old.splitlines(keepends=True)
        if not any(b"".join(lines[:i] + lines[i + 1:]) == now for i in range(len(lines))):
            raise ValueError("hosts изменился: старый откат не затирает новые строки")
        return _digest([old, now])
    raise PermissionError("Неизвестный старый откат")


def execute(row):
    """Не вызывает старые обработчики, меняющие cfg другого пользователя."""
    from recovery import actions
    from service.toolops import _command, _set_driver_start
    op, data = row["op"], row["data"]
    if op == "reg_set":
        from autoruns.actions import _undo_reg_set
        return _undo_reg_set(data)
    if op in ("reg_restore", "reg_restore_many"):
        for node in data["items"] if op == "reg_restore_many" else [data]:
            actions._restore_one(node)
    elif op in ("service_start", "service_mode"):
        _command(["sc.exe", "config", data["name"], "start=", data["mode"]])
    elif op == "driver_enable":
        _set_driver_start(data["service"], data["start"])
    elif op in ("task_enable", "task_enabled"):
        actions._set_task(data["name"], True if op == "task_enable" else data["enable"])
    elif op == "firewall_remove":
        from networkmonitor.firewall import _remove
        _remove(data["names"])
    elif op == "firewall_restore":
        from networkmonitor.firewall import _undo_unblock
        _undo_unblock(data)
    elif op == "pslog_policy_restore":
        from scanner.pslog import _write
        for key, value in data["old"].items():
            _write(key, value)
    elif op == "hosts_restore":
        from recovery import system
        with fs.owned(winapi.open_file(str(system.HOSTS_FILE), fs.READ | fs.WRITE, 1,
                                       winapi.OPEN_EXISTING)) as handle:
            payload = Path(data["backup"]).read_bytes()
            fd = winapi.fd_from_handle(fs.duplicate(handle), True)
            with os.fdopen(fd, "wb") as stream:
                stream.seek(0)
                stream.write(payload)
                stream.truncate()
                stream.flush()
                os.fsync(stream.fileno())
    else:
        raise PermissionError("Неизвестный старый откат")
    return "Старое действие отменено через проверенный адаптер: " + op


def run(operations, job):
    from recovery import journal
    from service.toolops import _digest
    if job.action in ("journal.legacy_plan", "journal.verify_local"):
        has_local = "handle" in job.request
        local_rows = []
        if has_local:
            with fs.owned(winapi.take_handle(job.owner[2], job.request["handle"])) as handle:
                fs.info(handle, directory=False)
                fs.local_path(handle)
                # Только исходный READ handle; не повышать права чтения пользовательского журнала.
                local_rows = [json.loads(line)
                              for line in fs.read(handle, 8 * 1024 * 1024).decode("utf-8").splitlines() if line.strip()]
        rows = journal.read_all()
        items = []
        for key in job.request["ids"]:
            local = next((row for row in local_rows if isinstance(row, dict) and row.get("id") == key), None)
            server = next((row for row in rows if isinstance(row, dict) and row.get("id") == key), None)
            if job.action == "journal.verify_local":
                server = None
            if local is not None and server is not None:
                raise ValueError("Дублирующийся идентификатор локального и серверного журнала")
            row = local if local is not None else server
            if row is None or row.get("undone") or journal.check(row) != "ok":
                raise PermissionError("Старый привилегированный откат требует подлинной подписанной записи")
            if job.action == "journal.verify_local":
                if local is None:
                    raise PermissionError("Подтверждается только запись исходного локального READ-дескриптора")
                items.append({"id": key, "digest": journal.record_digest(row)})
                continue
            items.append({"row": copy.deepcopy(row), "state": prepare(row), "local": local is not None})
        if job.action == "journal.verify_local":
            return {"verified": items}
        return {"ref": operations.catalog.issue(job.owner, "legacy-batch", {"items": items})}
    item = operations.catalog.get(job.owner, "legacy-batch", job.request["ref"])
    if not job.admin:
        raise NeedAdmin("Подтвердите один пакет совместимых подписанных старых откатов")
    for node in item.value["items"]:
        if journal.check(node["row"]) != "ok" or prepare(node["row"]) != node["state"]:
            raise ValueError("Старое действие или системный объект изменились после выбора")
        if not node["local"]:
            current = next((r for r in journal.read_all() if r["id"] == node["row"]["id"]), None)
            if current is None or _digest(current) != _digest(node["row"]):
                raise ValueError("Серверная запись уже изменена")
    operations.catalog.get(job.owner, "legacy-batch", job.request["ref"], consume=True)
    done, messages, errors, local_done = [], [], [], []
    for node in item.value["items"]:
        try:
            if prepare(node["row"]) != node["state"]:
                raise ValueError("Системный объект изменился перед старым откатом")
            messages.append(execute(node["row"]))
            changed: Callable[[str], None] | None = getattr(operations, "legacy_changed", None)
            if changed is not None:
                changed(node["row"]["op"])
            done.append(node["row"]["id"])
            if not node["local"]:
                journal.mark_undone([node["row"]["id"]], {node["row"]["id"]: node["row"]})
            else:
                local_done.append(node["row"]["id"])
        except (OSError, ValueError) as error:
            errors.append(str(error)[:1024])
    return {"undone": done, "messages": messages, "errors": errors, "local_undone": local_done}
