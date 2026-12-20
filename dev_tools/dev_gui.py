"""Запуск StretchBIT из исходников с локальным ядром. Только для разработки под Windows.

python dev_tools/dev_gui.py             — обычное окно и отдельный ServiceCore с UAC=
python dev_tools/dev_gui.py --check     — проверка связи без UAC, окна и защиты
python dev_tools/dev_gui.py --check-uac — та же проверка с настоящим UAC

Запускать только из доверенной рабочей копии. Открывать IDE без повышения.
Профиль отделён от установленной программы, действия в интерфейсе реальные.
"""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import threading
import time

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
WAIT_TIMEOUT = 258
STOP_TIMEOUT = 45
SYNCHRONIZE = 0x100000


def _profile():
    from usercontext import local_dir
    key = hashlib.sha256(os.path.normcase(str(ROOT)).encode()).hexdigest()[:16]
    return local_dir() / "StretchBIT-dev" / key


def _configure(folder: Path, *, backend=False):
    # До первого импорта userdata, trustseal и модулей, запоминающих пути.
    data = folder / "core"
    os.environ.update(
        STRETCHBIT_SERVICE_DEV="1", STRETCHBIT_WATCHDOG="0",
        STRETCHBIT_CONFIG_DIR=str(data if backend else folder / "profile"),
        STRETCHBIT_SERVICE_DIR=str(data), STRETCHBIT_SEAL_DIR=str(folder / "seal"),
    )
    os.environ.pop("STRETCHBIT_SEAL", None)
    import privatefiles
    privatefiles.protect_directory(folder)
    import datadirs
    datadirs.ROOT = folder
    datadirs.LOGS = folder / "logs"
    datadirs.REPORTS = folder / "reports"
    datadirs.CACHE = folder / "cache"
    import quarantine
    quarantine.QUARANTINE_DIR = folder / "quarantine"


def _pipe(nonce: str) -> str:
    if not re.fullmatch("[0-9a-f]{32}", nonce):
        raise ValueError("Неверный идентификатор запуска")
    return r"\\.\pipe\sbit-dev-gui-" + nonce


def _launch(*args, elevated=True):
    """Только этот файл и текущий Python. Отказ UAC не переключает GUI на локальную защиту."""
    from service.elevate import ERROR_CANCELLED, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas" if elevated else "open"
    info.lpFile, info.lpDirectory = sys.executable, str(ROOT)
    info.lpParameters = subprocess.list2cmdline(["-I", "-B", str(SCRIPT), *args])
    info.nShow = 0
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    if not shell.ShellExecuteExW(ctypes.byref(info)):
        if ctypes.get_last_error() == ERROR_CANCELLED:
            return None
        raise ctypes.WinError(ctypes.get_last_error())
    if not info.hProcess:
        raise OSError("Windows не вернула процесс ядра")
    return info.hProcess


def _check_client(client, owner, op):
    if (client.pid, client.extra.get("birth"), client.sid, client.session) == owner:
        return
    if (client.elevated and client.session == owner[3] and
            op in ("access.approval_info", "access.approve")):
        return
    raise PermissionError("Это ядро обслуживает только запустившее его окно")


def _serve(parent, owner, nonce, check):
    from service import core, secretstore, winapi
    from service.passwordauth import PasswordAuth
    from trustseal import is_admin
    stop = threading.Event()

    class LocalCore(core.ServiceCore):
        def handle(self, client, op, args):
            _check_client(client, owner, op)
            if op == "dev.info":
                return {"pid": os.getpid(), "admin": is_admin()}
            if op == "dev.stop":
                stop.set()
                return True
            return super().handle(client, op, args)

    if not check:
        from service.main import _prepare
        _prepare()
    data = core.data_dir()
    backend = LocalCore(data, auto_update=False)
    # DPAPI учётной записи ядра. С хранилищем установленной службы не пересекается.
    backend.password_auth = PasswordAuth(data, crypt=secretstore.crypt)
    try:
        # В повышенном процессе канал доступен только исходному SID, администраторам и SYSTEM.
        acl = f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;{owner[2]})" if is_admin() else None
        backend.start_pipe(name=_pipe(nonce), sddl=acl)
        # Дескриптор исходного процесса остаётся открыт до остановки, включая аварийный выход IDE.
        while not stop.is_set() and winapi.k32().WaitForSingleObject(parent, 250) == WAIT_TIMEOUT:
            pass
    finally:
        backend.stop()


def _core(nonce, pid, birth, mode):
    from service import toolprocesses, winapi
    from service.client import dev_server_check
    from trustseal import is_admin
    _pipe(nonce)
    if mode not in ("gui", "check", "check-uac") or is_admin() != (mode != "check"):
        return 5
    pid = int(pid)
    k = winapi.k32()
    parent = k.OpenProcess(SYNCHRONIZE | winapi.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not parent:
        return 5
    try:
        sid, session = winapi.process_sid(pid), winapi.session_of(pid)
        if (not sid or session <= 0 or session != winapi.session_of(os.getpid()) or
                int(birth) != toolprocesses.creation(parent) or not dev_server_check()(pid)):
            return 5
        owner = pid, int(birth), sid, session
        if mode == "gui":
            # Путь вычисляет повышенный процесс. GUI не передаёт пути для записи с правами.
            _configure(_profile() / "backend" / sid, backend=True)
            _serve(parent, owner, nonce, False)
        else:
            with tempfile.TemporaryDirectory(prefix="stretchbit-core-") as folder:
                _configure(Path(folder), backend=True)
                _serve(parent, owner, nonce, True)
    finally:
        winapi.close(parent)
    return 0


def _connection(nonce, pid):
    from service.client import ServiceClient, dev_server_check
    check = dev_server_check()
    return ServiceClient(_pipe(nonce), verify_server=lambda actual: actual == pid and check(actual))


def _ready(nonce, handle, elevated):
    from service import client, protocol, winapi
    from service.passwordpolicy import ACCESS_VERSION
    import psutil
    k = winapi.k32()
    k.GetProcessId.argtypes = [wintypes.HANDLE]
    k.GetProcessId.restype = wintypes.DWORD
    launched = k.GetProcessId(handle)
    if not launched:
        raise OSError("Не удалось определить PID ядра")
    check = client.dev_server_check()

    def matches(pid):
        # Виртуальное окружение Windows запускает основной Python через перенаправляющий exe.
        try:
            return check(pid) and (pid == launched or (
                sys.prefix != sys.base_prefix and psutil.Process(pid).ppid() == launched))
        except psutil.Error:
            return False

    channel = client.ServiceClient(_pipe(nonce), verify_server=matches, timeout=5)
    try:
        deadline = time.monotonic() + 30
        while k.WaitForSingleObject(handle, 100) == WAIT_TIMEOUT:
            try:
                info = channel.call("dev.info")
                break
            except client.ServiceUnavailable:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Ядро не ответило за 30 секунд") from None
        else:
            raise OSError("Ядро завершилось до подключения. Проверьте Python и права доступа")
        if not matches(info["pid"]) or info["admin"] != elevated:
            raise PermissionError("Неверный процесс или права ядра")
        hello = channel.call("hello", protocol=protocol.PROTOCOL)
        if hello["protocol"] != protocol.PROTOCOL or hello["elevated"]:
            raise PermissionError("Несовместимый протокол или повышенные права у окна")
        if channel.call("access.status")["version"] != ACCESS_VERSION:
            raise RuntimeError("Несовместимая версия управления доступом")
        return info["pid"]
    finally:
        channel.close()


class CoreShutdownError(RuntimeError):
    """GUI уже завершён, не удалось дождаться штатной остановки ядра."""


def _stop_core(nonce, pid, handle, kernel):
    try:
        control = _connection(nonce, pid)
        try:
            control.call("dev.stop", timeout=3)
        finally:
            control.close()
    except (OSError, EOFError, ValueError, RuntimeError) as error:
        raise CoreShutdownError(f"Не удалось подтвердить остановку ядра PID {pid}: {error}") from error
    result = kernel.WaitForSingleObject(handle, STOP_TIMEOUT * 1000)
    if result == WAIT_TIMEOUT:
        raise CoreShutdownError(f"Ядро PID {pid} не завершилось за {STOP_TIMEOUT} секунд")
    if result != 0:
        raise CoreShutdownError(f"Не удалось проверить завершение ядра PID {pid} (код {result})")


@contextmanager
def _running_core(mode):
    from service import elevate, toolprocesses, winapi
    k = winapi.k32()
    nonce = secrets.token_hex(16)
    birth = toolprocesses.creation(k.GetCurrentProcess())
    handle = _launch("--core", nonce, str(os.getpid()), str(birth), mode, elevated=mode != "check")
    if handle is None:
        raise PermissionError("Запуск отменён в запросе UAC")
    try:
        pid = _ready(nonce, handle, mode != "check")
        try:
            yield nonce, pid
        finally:
            _stop_core(nonce, pid, handle, k)
            code = elevate.exit_code(handle)
            if code is not None:
                handle = None  # exit_code закрыл дескриптор
            if code != 0:
                raise CoreShutdownError(f"Ядро завершилось с кодом {code}")
    finally:
        winapi.close(handle)


def _approve(nonce, pid, ticket):
    """Отдельный процесс после UAC. Доступен только канал этого запуска из исходников."""
    if not re.fullmatch("[0-9a-f]{64}", ticket) or not pid.isdecimal():
        return 5
    _pipe(nonce)
    from trustseal import is_admin
    if not is_admin():
        return 5
    from service import passwordclient
    return passwordclient._approve_ticket(_connection(nonce, int(pid)), ticket)


def _run_gui(nonce, pid):
    # Все адаптеры живут только в этом экземпляре интерпретатора.
    from service import client, passwordclient, protocol
    from ui import notify, settings
    import selfguard

    def request_uac(ticket):
        # Только заявка и идентификаторы локального ядра, без пароля и путей профиля.
        handle = _launch("--approve", nonce, str(pid), ticket)
        passwordclient._wait_for_approval(handle, ticket)

    def connect():
        connection = client._ready_client(_connection(nonce, pid))
        if connection is None:
            raise ConnectionError("Окно потеряло связь со своим ядром")
        return connection

    protocol.pipe_name = lambda: _pipe(nonce)
    client.connect = connect
    passwordclient._request_uac = request_uac
    settings.ensure_autostart = settings.ensure_explorer_menu = notify.register = lambda: None
    selfguard.start = lambda *args, **kwargs: False
    runpy.run_path(str(ROOT / "gui.py"), run_name="__main__")


def _run(folder, mode):
    _configure(folder)
    with _running_core(mode) as (nonce, pid):
        if mode == "gui":
            print(f"Локальное ядро PID {pid}. Профиль разработки: {folder}", flush=True)
            _run_gui(nonce, pid)
            return
        connection = _connection(nonce, pid)
        try:
            if connection.call("status")["running"]:
                raise RuntimeError("В проверочном режиме запущена защита")
            ticket = connection.call("access.propose", scope="settings", seconds=300)["ticket"]
            connection.call("access.abandon", ticket=ticket)
            if connection.call("access.valid", scope="settings"):
                raise RuntimeError("Отменённая заявка дала доступ")
        finally:
            connection.close()
    print(f"OK ({mode}). Ядро PID {pid}, связь и отмена заявки проверены. Ядро остановлено.")


def main(argv):
    if getattr(sys, "frozen", False) or sys.platform != "win32":
        raise SystemExit("Требуется запуск из исходников под Windows")
    os.chdir(ROOT)
    if argv[:1] in (["--core"], ["--approve"]):
        if argv[0] == "--core":
            return _core(*argv[1:]) if len(argv) == 5 else 5
        return _approve(*argv[1:]) if len(argv) == 4 else 5
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="проверить ядро без повышения")
    group.add_argument("--check-uac", action="store_true", help="проверить ядро с UAC без GUI")
    args = parser.parse_args(argv)
    from trustseal import is_admin
    if is_admin():
        raise PermissionError("Запустите IDE или терминал без прав администратора")
    if args.check or args.check_uac:
        with tempfile.TemporaryDirectory(prefix="stretchbit-dev-") as folder:
            _run(Path(folder), "check-uac" if args.check_uac else "check")
    else:
        _run(_profile(), "gui")
    return 0


if __name__ == "__main__":
    # Прямой запуск из IDE и изолированный дочерний Python (-I).
    sys.path.insert(0, str(ROOT))
    try:
        sys.exit(main(sys.argv[1:]))
    except CoreShutdownError as error:
        sys.exit(f"Ошибка остановки StretchBIT: {error}")
    except (OSError, EOFError, ValueError, RuntimeError) as error:
        sys.exit(f"Ошибка запуска StretchBIT: {error or 'процесс ядра закрыл канал'}")
