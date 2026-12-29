"""Наблюдения GUI. Не запускает ядро и не меняет задания или права."""
import logging
import threading
import time

from diag import events

_lock = threading.Lock()
_state = {"attempts": 0, "last": 0, "version": "", "reason": "", "busy": "", "online": False}
_checking = False
_checked = 0.0


def snapshot():
    with _lock:
        return dict(_state)


def connected(hello):
    import appinfo
    version = hello.get("version") if isinstance(hello, dict) else None
    with _lock:
        _state.update(version="совпадает" if version == appinfo.VERSION else "отличается" if version else "—")
    if version and version != appinfo.VERSION:
        events.emit("service", "CORE_VERSION_MISMATCH")
    link(True)


def link(online):
    with _lock:
        offline = _state.get("down")
        if online:
            _state.update(online=True, last=time.time(), attempts=0, reason="", busy="", down=0)
        else:
            _state.update(online=False, reason="network", down=offline or time.monotonic())
    if online and offline:
        events.emit("service", "CORE_CONNECTION_RESTORED", logging.INFO,
                    duration_ms=int((time.monotonic() - offline) * 1000))
    elif not online:
        events.emit("service", "CORE_CONNECTION_LOST", reason="network")
        inspect_async()


def deferred(reason):
    with _lock:
        old = _state["busy"]
        _state["busy"] = reason
    if reason and reason != old:
        events.emit("service", "CORE_BUSY", reason="busy", result="deferred")


def failed(reason):
    stopped = reason == "stopped"
    if stopped:
        reason = "missing"
    with _lock:
        attempts = _state["attempts"] + 1
        _state.update(online=False, attempts=attempts, reason=reason, down=_state.get("down") or time.monotonic())
    event = {"identity": "CORE_IDENTITY_FAILED", "access": "CORE_ACCESS_DENIED",
             "busy": "CORE_BUSY", "missing": "CORE_PROCESS_MISSING" if stopped else "CORE_CONNECTION_LOST",
             "timeout": "CORE_CONNECTION_TIMEOUT"}.get(reason, "CORE_CONNECTION_LOST")
    events.emit("service", event, reason=reason, attempt=attempts)
    inspect_async()


def inspect_async(force=False):
    global _checking, _checked
    import sys
    if not getattr(sys, "frozen", False):
        return
    with _lock:
        if _checking or (not force and _checked and time.monotonic() - _checked < 60):
            return
        _checking = True
        _checked = time.monotonic()

    def job():
        global _checking
        try:
            result = inspect_backend()
            with _lock:
                _state.update(result)
                missing = not _state["online"] and result.get("process") == "не запущен"
            if missing:
                events.emit("service", "CORE_PROCESS_MISSING", reason="missing")
        except Exception:
            with _lock:
                _state.update(state="нет данных", process="неизвестно", code=None)
        finally:
            with _lock:
                _checking = False
    threading.Thread(target=job, name="core-status", daemon=True).start()


def inspect_backend():
    import deployment
    if deployment.installed_with_service():
        from service import protocol, scm
        info = scm.query(protocol.service_name())
        if not info:
            return dict(state="нет данных о службе", process="неизвестно", code=None)
        state = {1: "остановлена", 2: "запускается", 3: "останавливается", 4: "выполняется"}
        return dict(state=state.get(info["state"], "другое"), code=info["exit_code"],
                    process="запущен" if info["pid"] else "не запущен")
    import psutil
    import syscmd
    import os
    import sys
    result = syscmd.powershell(
        "$ErrorActionPreference='Stop';$s=New-Object -ComObject Schedule.Service;$s.Connect();"
        "$t=$s.GetFolder('\\').GetTask($env:STRETCHBIT_STATUS_TASK);"
        "Write-Output $t.State;Write-Output $t.LastTaskResult",
        env={"STRETCHBIT_STATUS_TASK": deployment.task_name()}, timeout=6)
    parts = result.stdout.split() if result.returncode == 0 else []
    state = {1: "отключено", 2: "в очереди", 3: "готово", 4: "выполняется"}
    status = state.get(int(parts[0]), "неизвестно") if len(parts) == 2 else "не найдено или нет доступа"
    process = "неизвестно"
    try:
        pid = int((deployment.package_root() / "archive-host.pid").read_text(encoding="ascii"))
        if pid > 0:
            process = ("запущен" if os.path.normcase(psutil.Process(pid).exe()) == os.path.normcase(sys.executable)
                       else "не запущен")
    except psutil.NoSuchProcess:
        process = "не запущен"
    except (ValueError, OSError, psutil.AccessDenied):
        pass
    return dict(state=status, process=process, code=int(parts[1]) if len(parts) == 2 else None)
