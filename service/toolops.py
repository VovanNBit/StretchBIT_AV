"""Операции над результатами собственной диагностики backend, не над словарём GUI."""
import hashlib
import json
import stat
from dataclasses import asdict
from pathlib import Path

from service.toolcatalog import Catalog
from service import toolautoruns, toolbatch, toolextensions, tooljournal, toolnetwork, toolprocesses, toolscanfiles
from service import toollegacy, tooltrust, toolusb, toolvss, toolwalk

OPERATIONS = frozenset({"drivers.list", "drivers.disable", "checks.scan", "checks.fix", "checks.unlock",
                        *toolprocesses.OPERATIONS, *toolautoruns.OPERATIONS, *toolextensions.OPERATIONS,
                        *toolbatch.OPERATIONS, *toolscanfiles.OPERATIONS, *toolnetwork.OPERATIONS,
                        *tooljournal.OPERATIONS, *toolwalk.OPERATIONS, *toolusb.OPERATIONS, *toolvss.OPERATIONS,
                        *toollegacy.OPERATIONS, *tooltrust.OPERATIONS})
REFERENCED = frozenset({"drivers.disable", "checks.fix", "checks.unlock",
                        *toolprocesses.REFERENCED, *toolautoruns.REFERENCED, *toolextensions.REFERENCED,
                        *toolbatch.REFERENCED, *toolscanfiles.REFERENCED, *tooljournal.REFERENCED,
                        *toolwalk.REFERENCED, *toolusb.REFERENCED, *toolvss.REFERENCED,
                        *toollegacy.REFERENCED, *tooltrust.REFERENCED})


def _digest(value) -> str:
    def binary(item):
        if isinstance(item, bytes):
            return {"binary": item.hex()}
        raise TypeError("Неподдерживаемое состояние инструмента")
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     default=binary).encode()).hexdigest()


def _machine_key(path: str) -> None:
    import winacl
    safe, reason = winacl.registry_admin_only(path)
    if not safe:
        raise PermissionError(reason)


def _service_state(name: str) -> dict:
    import winreg
    if not isinstance(name, str) or not name or len(name) > 256 or any(c in name for c in "\\/\0\r\n"):
        raise ValueError("Неверная служба в результатах диагностики")
    path = "SYSTEM\\CurrentControlSet\\Services\\" + name
    _machine_key(path)
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        return {field: winreg.QueryValueEx(key, field)[0] for field in ("Start", "Type", "ImagePath")}


def _trusted_file(path: Path) -> None:
    _trusted_path(path, file_leaf=True)
    if path.stat().st_nlink != 1:
        raise PermissionError("Жёсткие ссылки не допускаются в изменяемом системном файле")


def _trusted_parent(path: Path) -> None:
    _trusted_path(path.parent, file_leaf=False)


def _trusted_path(path: Path, *, file_leaf: bool) -> None:
    import winacl
    if not local_file(path):
        raise PermissionError("Привилегированный инструмент не открывает удалённые/необычные пути")
    # Сначала предки: нельзя даже читать потомка user-controlled junction от SYSTEM.
    for part in reversed([path, *path.parents]):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise PermissionError("Точки повторной обработки в системном пути запрещены")
        if part == path:
            mask = winacl.FILE_MASK if file_leaf else winacl.FOLDER_MASK
        elif file_leaf and part == path.parent:
            mask = winacl.FOLDER_MASK
        else:
            mask = winacl.ANCESTOR_MASK
        reason = winacl._problem(part, mask, "системного пути")
        if reason:
            raise PermissionError(reason)


def local_file(path: Path) -> bool:
    import ctypes
    if not path.is_absolute() or len(path.drive) != 2 or path.drive[1] != ":" or \
            any(":" in part for part in path.parts[1:]):
        return False
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    return kernel.GetDriveTypeW(path.anchor) == 3  # DRIVE_FIXED, не SMB и не пользовательское сопоставление.


def _command(args: list[str]) -> str:
    from recovery.system import run_tool
    import syscmd
    return run_tool([syscmd.system_exe(args[0]), *args[1:]])


def _state(fix: dict) -> str:
    """Состояние ровно затрагиваемого объекта для CAS-проверки и отката."""
    from recovery import registry
    op = fix["op"]
    if op in ("reg_set", "reg_delete"):
        if fix["hive"] != "HKLM":
            raise PermissionError("Личный реестр изменяется исходным пользовательским GUI")
        _machine_key(fix["path"])
        return _digest(registry.read_value("HKLM", fix["path"], fix["name"]))
    if op == "service_mode":
        return _digest(_service_state(fix["name"]))
    if op == "startup_move":
        from service import toolstartup
        return toolstartup.state(Path(fix["path"]))
    if op == "hosts_remove":
        from recovery.system import HOSTS_FILE
        _trusted_file(HOSTS_FILE)
        return hashlib.sha256(HOSTS_FILE.read_bytes()).hexdigest()
    if op == "bcd_set":
        from recovery import checks
        values = checks.parse_bcd(_command(["bcdedit.exe", "/enum", "{current}"]))
        return _digest(values.get(fix["element"]))
    if op == "task_enabled":
        import syscmd
        name = fix["name"]
        parts = name.lstrip("\\").split("\\")
        if any(not part or part in (".", "..") or ":" in part or "\0" in part for part in parts):
            raise ValueError("Неверная системная задача")
        from service.scopedfs import name_ok
        for part in parts:
            name_ok(part)
        _trusted_file(Path(syscmd.SYSTEM32) / "Tasks" / Path(*parts))
        try:
            return _digest(_command(["schtasks.exe", "/Query", "/TN", name, "/XML"]))
        except OSError:
            raise OSError("Не удалось проверить определение задачи") from None
    if op == "firewall_state" and fix["profile"] in ("domain", "private", "public"):
        return _digest(_command(["netsh.exe", "advfirewall", "show", fix["profile"] + "profile"]))
    raise PermissionError("Для этого исправления ещё нет безопасной проверки состояния")


class Operations:
    def __init__(self):
        self.catalog = Catalog()
        from service.toolscopes import Scopes
        self.scopes = Scopes()
        from recovery import journal
        journal.UNDO_HANDLERS["tool.driver"] = undo_driver
        journal.UNDO_HANDLERS["tool.recovery"] = undo_recovery
        from service.toolstartup import undo
        journal.UNDO_HANDLERS["tool.startup"] = undo
        from service.toolfiles import undo as undo_file
        journal.UNDO_HANDLERS["tool.file"] = undo_file
        journal.UNDO_HANDLERS["tool.extension"] = toolextensions.undo
        journal.UNDO_HANDLERS["tool.usb"] = toolusb.undo
        journal.UNDO_HANDLERS["tool.vss"] = toolvss.undo

    def run(self, job):
        if job.action in tooltrust.OPERATIONS:
            return tooltrust.run(self, job)
        if job.action in toollegacy.OPERATIONS:
            return toollegacy.run(self, job)
        if job.action in toolvss.OPERATIONS:
            return toolvss.run(self, job)
        if job.action in toolusb.OPERATIONS:
            return toolusb.run(self, job)
        if job.action in toolwalk.OPERATIONS:
            return toolwalk.run(self, job)
        if job.action in tooljournal.OPERATIONS:
            return tooljournal.run(self, job)
        if job.action in toolnetwork.OPERATIONS:
            return toolnetwork.run(self, job)
        if job.action in toolscanfiles.OPERATIONS:
            return toolscanfiles.run(self, job)
        if job.action in toolbatch.OPERATIONS:
            return toolbatch.run(self, job)
        if job.action in toolprocesses.OPERATIONS:
            return toolprocesses.run(self, job)
        if job.action in toolautoruns.OPERATIONS:
            return toolautoruns.run(self, job)
        if job.action in toolextensions.OPERATIONS:
            return toolextensions.run(self, job)
        if job.action == "drivers.list":
            return self.drivers(job)
        if job.action == "drivers.disable":
            return self.disable_driver(job)
        if job.action == "checks.scan":
            return self.checks(job)
        if job.action in ("checks.fix", "checks.unlock"):
            return self.repair(job)
        raise ValueError("Неизвестная операция диагностики")

    def drivers(self, job):
        from scanner import drivers
        self.catalog.clear(job.owner, "driver")
        db = drivers.load_db()
        rows = []
        for driver in drivers.list_drivers()[:2048]:
            # Только чтение/проверка. Никакие драйверы или образцы здесь не загружаются.
            if local_file(Path(driver.path)):
                try:
                    _trusted_path(Path(driver.path), file_leaf=True)
                    drivers.check(driver, db)
                except OSError as error:
                    driver.error = str(error)
            else:
                driver.error = "Удалённый/необычный путь не открывается системным ядром"
            ref, error = "", ""
            if driver.service:
                try:
                    stamp = _service_state(driver.service)
                    if stamp["Type"] in (1, 2, 8) and stamp["Start"] != 4:
                        ref = self.catalog.issue(job.owner, "driver", asdict(driver), stamp)
                except (OSError, ValueError) as exc:
                    error = str(exc)
            rows.append({"item": asdict(driver), "ref": ref, "access_error": error})
        return rows

    def disable_driver(self, job):
        from recovery import journal
        item = self.catalog.get(job.owner, "driver", job.request["ref"])
        name = item.value["service"]
        before = _service_state(name)
        if before != item.stamp:
            raise ValueError("Служба драйвера изменилась; обновите список")
        if before["Start"] in (0, 1) and not job.admin:
            from service.toolpermissions import NeedAdmin
            raise NeedAdmin("Отключение загрузочного/системного драйвера требует администратора")
        if before["Type"] not in (1, 2, 8):
            raise PermissionError("Это не служба драйвера")
        self.catalog.get(job.owner, "driver", job.request["ref"], consume=True)
        _set_driver_start(name, 4)
        after = {**before, "Start": 4}
        if _service_state(name) != after:
            raise OSError("Конфигурация драйвера одновременно изменилась; автоматический откат не создан")
        journal.log_action(f"Отключён драйвер {name}", "tool.driver",
                           {"tool_owner": job.owner[0], "service": name, "before": before,
                            "after": after, "image": item.value["path"],
                            "image_sha": item.value.get("sha256", ""),
                            "tool_admin_undo": before["Start"] in (0, 1) or not item.value.get("sha256")})
        return f"Драйвер {name} отключён. Загруженный драйвер не выгружается принудительно."

    def checks(self, job):
        from recovery import checks, registry
        self.catalog.clear(job.owner, "finding")
        self.catalog.clear(job.owner, "policy")
        with registry.user_scope(job.owner[0]):
            result = checks.run_all()
        findings = {}
        for category, items in result.findings.items():
            findings[category] = []
            for finding in items[:2048]:
                ref, error = "", ""
                if finding.fix and finding.fix.get("hive") != "HKCU":
                    try:
                        ref = self.catalog.issue(job.owner, "finding", asdict(finding), _state(finding.fix))
                    except (OSError, ValueError) as exc:
                        error = str(exc)
                findings[category].append({"item": asdict(finding), "ref": ref, "access_error": error})
        hits = []
        for hit in result.hits[:2048]:
            ref, error = "", ""
            if hit.hive == "HKLM":
                fix = _policy_fix(hit)
                try:
                    ref = self.catalog.issue(job.owner, "policy", asdict(hit), _state(fix))
                except (OSError, ValueError) as exc:
                    error = str(exc)
            hits.append({"item": asdict(hit), "ref": ref, "access_error": error})
        return {"findings": findings, "hits": hits, "policy_error": result.policy_error}

    def repair(self, job):
        from recovery import actions, checks, journal, policies, registry
        kind = "finding" if job.action == "checks.fix" else "policy"
        item = self.catalog.get(job.owner, kind, job.request["ref"], consume=True)
        with registry.user_scope(job.owner[0]):
            if kind == "finding":
                finding = checks.Finding(**item.value)
                fresh = checks.CHECKS[finding.category]()
                if not any(asdict(value) == item.value for value in fresh):
                    raise ValueError("Находка изменилась; повторите проверку")
                fix = finding.fix
                change = lambda: actions.apply_fix(finding)
            else:
                hit = policies.PolicyHit(**item.value)
                if not any(asdict(value) == item.value for value in policies.scan_restrictions()):
                    raise ValueError("Политика изменилась; повторите проверку")
                fix = _policy_fix(hit)
                change = lambda: actions.unlock_hits([hit])
            if _state(fix) != item.stamp:
                raise ValueError("Системный объект изменился; повторите проверку")
            # Старые обработчики не публикуют неподконтрольные откаты отдельно.
            with journal.capture() as records:
                message = change()
            after = _state(fix)
        journal.log_action(message.splitlines()[0], "tool.recovery",
                           {"tool_owner": job.owner[0], "tool_admin_undo": True,
                            "fix": fix, "before": item.stamp, "after": after, "records": records})
        return message


def _policy_fix(hit):
    return {"op": "reg_set" if hit.default is not None else "reg_delete", "hive": hit.hive,
            "path": hit.path, "name": hit.name}


def _set_driver_start(name: str, start: int):
    import winreg
    if type(start) is not int or start not in range(5):
        raise ValueError("Неверный режим драйвера")
    _service_state(name)  # Проверить тип объекта/права до открытия на изменение.
    path = "SYSTEM\\CurrentControlSet\\Services\\" + name
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, start)


def undo_driver(data):
    if _service_state(data["service"]) != data["after"]:
        raise ValueError("Служба драйвера изменилась после действия; откат отменён")
    if data.get("image_sha"):
        path = Path(data["image"])
        _trusted_path(path, file_leaf=True)
        import programfiles
        with programfiles.locked_input(path, path.parent) as (stream, _):
            if hashlib.file_digest(stream, "sha256").hexdigest() != data["image_sha"]:
                raise ValueError("Файл драйвера изменён; автоматический откат отменён")
    _set_driver_start(data["service"], data["before"]["Start"])
    return "Прежний режим запуска драйвера восстановлен"


def undo_recovery(data):
    from recovery import actions, journal  # noqa: F401 — регистрация разрешённых обработчиков
    if _state(data["fix"]) != data["after"]:
        raise ValueError("Системный объект изменился после исправления; откат отменён")
    allowed = {"reg_restore", "reg_restore_many", "hosts_restore", "service_mode",
               "task_enabled", "firewall_state", "bcd_set", "reg_set", "service_start", "task_enable"}
    if any(record["op"] not in allowed for record in data["records"]):
        raise PermissionError("Недопустимый откат системного инструмента")
    messages = []
    for record in reversed(data["records"]):
        if record["op"] == "hosts_restore":
            path = Path(record["data"]["backup"])
            if not path.is_relative_to(journal.BACKUP_DIR):
                raise PermissionError("Резервная копия находится вне журнала")
            _trusted_file(path)
            if hashlib.sha256(path.read_bytes()).hexdigest() != data["before"]:
                raise ValueError("Резервная копия hosts изменена")
        messages.append(journal.UNDO_HANDLERS[record["op"]](record["data"]))
    return "\n".join(messages)
