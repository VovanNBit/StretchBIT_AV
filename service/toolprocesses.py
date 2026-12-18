"""Диагностика процессов без выдачи сырых данных памяти и системного токена GUI."""
import os
from contextlib import contextmanager
from dataclasses import asdict

OPERATIONS = frozenset({"process.list", "process.memory", "process.scan", "process.story",
                        "process.terminate", "process.suspend", "process.resume"})
REFERENCED = OPERATIONS - {"process.list"}


def creation(handle):
    import ctypes
    from ctypes import wintypes
    from service import winapi
    values = [wintypes.FILETIME() for _ in range(4)]
    api = winapi.k32().GetProcessTimes
    api.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
    if not api(handle, *(ctypes.byref(value) for value in values)):
        raise OSError("Не удалось подтвердить время создания процесса")
    return (values[0].dwHighDateTime << 32) | values[0].dwLowDateTime


def identity(info):
    from service import winapi
    handle = winapi.k32().OpenProcess(0x1000, False, info.pid)
    if not handle:
        raise OSError("Процесс недоступен")
    try:
        birth = creation(handle)
        # Проверка того же снимка, затем точный FILETIME для всех следующих обращений.
        if abs(birth / 10_000_000 - 11644473600 - info.created) > 0.00001:
            raise OSError("Процесс изменился во время получения снимка")
        exe = winapi.process_image(info.pid)
        return {"pid": info.pid, "created": info.created, "birth": birth,
                "name": os.path.basename(exe) if exe else info.name, "exe": exe}
    finally:
        winapi.close(handle)


@contextmanager
def pinned(item):
    """Живой handle удерживает объект/PID Windows от повторного использования."""
    from service import winapi
    pid = item["pid"]
    handle = winapi.k32().OpenProcess(0x1000, False, pid)
    if not handle:
        raise PermissionError("Процесс недоступен или завершился")
    try:
        if creation(handle) != item["birth"]:
            raise ValueError("PID уже принадлежит другому процессу; обновите список")
        yield
    finally:
        winapi.close(handle)


def run(operations, job):
    from processmanager import system
    from service import winapi
    if winapi.current_sid() == "S-1-5-18":
        system.enable_debug_privilege()  # Только уже привилегированный backend, не токен GUI.
    if job.action == "process.list":
        rows = []
        for item in system.take_snapshot()[:2048]:
            ref = ""
            if item.pid not in (0, 4, os.getpid()) and item.created > 0:
                try:
                    ref = operations.catalog.issue(job.owner, "process", identity(item))
                except OSError:
                    pass
            rows.append({"item": asdict(item), "ref": ref})
        return rows
    selection = operations.catalog.get(job.owner, "process", job.request["ref"])
    item = selection.value
    with pinned(item):
        pid = item["pid"]
        # Нельзя использовать инструменты против самого backend/другой копии программы.
        import ownproc
        if ownproc.is_own_process(pid, item.get("exe") or None):
            raise PermissionError("Процессы StretchBIT исключены из этих операций")
        if job.action == "process.story":
            # История доступна через удостоверенную ссылку без UAC; предупреждение
            # о возможном повторном использовании PID остаётся в результате.
            from processmanager import story
            return ("Исторические события привязаны к PID, не к подтверждённому владельцу; "
                    "возможны сведения о прежнем процессе с тем же PID.\n\n" + story.render(pid))
        if job.action in ("process.terminate", "process.suspend", "process.resume"):
            # Права даёт backend, но критические/защищённые процессы остаются запрещены.
            _, _, critical = system.query_flags(pid)
            fresh = next((value for value in system.take_snapshot()
                          if value.pid == pid and abs(value.created - item["created"]) <= 0.001), None)
            if fresh is None or fresh.protected or critical:
                raise PermissionError("Системный/критический процесс: действие запрещено")
            return system.run_action(job.action.removeprefix("process."), fresh)
        if job.action == "process.memory":
            from processmanager import memdeep
            report = memdeep.inspect_process(pid, item["name"])
            report.regions = report.regions[:8192]
            report.modules = report.modules[:2048]
            # Ни байтов памяти, ни операции ReadProcessMemory(address,size) в API нет.
            return asdict(report)
        if job.action == "process.scan":
            from processmanager import memscan
            rules = memscan.get_rules("memory_all" if job.request.get("community") else "memory")
            result = memscan.scan_process(rules, pid, full=job.request.get("full", False))
            # Только имена правил/статус, не совпавшие строки или дамп процесса.
            result.matches = result.matches[:256]
            result.tiers = dict(list(result.tiers.items())[:256])
            if getattr(result, "risk_groups", None):
                from scanner import risk
                risk.process(pid, item["created"], memory=result.risk_groups)
            response = asdict(result)
            response.pop("risk_groups", None)  # схема IPC остаётся прежней
            return response
    raise ValueError("Неизвестная операция процесса")
