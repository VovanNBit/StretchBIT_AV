"""Интеграция архивной установки с Windows. Системные операции выполняет мастер после UAC."""
import ctypes
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import archive_runtime
import deployment
import programfiles
import syscmd

STOP = "archive-stop.json"
EXE = "StretchBIT.exe"


@contextmanager
def exclusive(name):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel.CreateMutexW(None, False, name)
    error = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(error)
    try:
        if error == 183:
            raise OSError("Другой мастер StretchBIT уже запущен.")
        yield
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def rename_folder(source, target):
    """Фильтр файловой системы может кратковременно удерживать каталог."""
    for attempt in range(6):
        try:
            source.rename(target)
            return
        except OSError as error:
            if attempt == 5 or getattr(error, "winerror", None) not in (5, 32, 33) or target.exists():
                raise
            time.sleep(0.1 * (attempt + 1))


def delete_on_reboot(path):
    move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
    move.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint)
    move.restype = ctypes.c_int
    if not move(str(path), None, 4):  # MOVEFILE_DELAY_UNTIL_REBOOT
        raise ctypes.WinError(ctypes.get_last_error())


def tasks():
    # Только задачи семейства ZIP. Ошибку перечисления нельзя считать пустым списком.
    result = syscmd.powershell(
        "$s=New-Object -ComObject Schedule.Service;$s.Connect();"
        "$r=@{};foreach($t in $s.GetFolder('\\').GetTasks(1)){"
        "if($t.Name -like 'StretchBIT-Archive-*'){$r[$t.Name.ToLowerInvariant()]=$t.Xml}};"
        "ConvertTo-Json -InputObject $r -Compress")
    if result.returncode:
        raise OSError("Планировщик не вернул список задач StretchBIT.")
    import json
    return json.loads(result.stdout)


def owned_task(root, inventory):
    name = deployment.task_name(root)
    xml = inventory.get(name.lower())
    if xml is not None and not archive_runtime.task_matches(xml, root):
        raise PermissionError(f"Другая задача занимает имя {name}. Автоматическая замена запрещена.")
    return xml is not None


def delete_task(root):
    if owned_task(root, tasks()):
        archive_runtime._task_command(["/Delete", "/TN", deployment.task_name(root), "/F"],
                                      "Не удалось удалить задачу ядра")


def processes(root):
    import psutil
    result = []
    for process in psutil.process_iter(["exe", "cmdline"]):
        info = process.info
        if info["exe"] and Path(info["exe"]) == root / EXE:
            result.append((process, info["cmdline"] or []))
    return result


def stop(root, legacy=False, ignore_pid=None):
    """Метка доступна для записи только администраторам. Обычный выход GUI её не создаёт."""
    import psutil
    from service import winapi
    if root.is_dir():
        marker = root / STOP
        marker.unlink(missing_ok=True)
        programfiles.write_new(marker, str(os.getpid()).encode())
        programfiles.publish_acl(marker)
    if legacy and owned_task(root, tasks()) and any("--archive-host" in args for _, args in processes(root)):
        # В rc.4 и ранних rc.5 обработчика штатного завершения ещё не было.
        archive_runtime._task_command(["/End", "/TN", deployment.task_name(root)],
                                      "Не удалось остановить прежнее ядро")
    deadline = time.monotonic() + 55
    while True:
        running = [(p, args) for p, args in processes(root) if p.pid != ignore_pid]
        if not running:
            break
        if time.monotonic() >= deadline:
            raise OSError("Закройте прежний StretchBIT через «Выход» в трее и повторите операцию.")
        for process, args in running:
            if "--archive-host" in args and winapi.process_sid(process.pid) not in ("", "S-1-5-18"):
                raise OSError("Невозможно подтвердить владельца работающего ядра.")
        psutil.wait_procs([p for p, _ in running], timeout=0.5)


def stopping(root):
    """Ограниченный по времени запрос от защищённого мастера, а не произвольный IPC."""
    import winacl
    from service import winapi
    path = root / STOP
    if not path.is_file():
        return False
    try:
        if not winacl.admin_only(path)[0] or path.stat().st_size > 12:
            return False
        pid = int(path.read_text(encoding="ascii"))
        image = Path(winapi.process_image(pid))
        if not image.name:
            # Пользователь без доступа к повышенному процессу видит только
            # краткоживущую метку, запись в которую разрешена BA и SYSTEM.
            return 0 <= time.time() - path.stat().st_mtime < 65
        return (image.name == EXE and image.parent.parent == deployment.program_files()
                and image.parent.name.startswith("StretchBIT-maint-") and winacl.admin_only(image)[0])
    except (OSError, ValueError):
        return False


def register(root, data, remove=False):
    import winreg
    key = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\StretchBIT-Archive-"
           + data["edition"])
    title = "StretchBIT" + (" Test" if data["edition"] == "test" else "") + " (ZIP)"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            if Path(winreg.QueryValueEx(handle, "InstallLocation")[0]) != root:
                raise PermissionError("Запись удаления принадлежит другой установке.")
    except FileNotFoundError:
        if remove:
            return
    if remove:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key)
        return
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
        values = {"InstallLocation": str(root), "DisplayName": title, "DisplayVersion": data["version"],
                  "DisplayIcon": str(root / EXE), "UninstallString": f'"{root / EXE}" --archive-remove'}
        for name, value in values.items():
            winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, value)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(handle, name, 0, winreg.REG_DWORD, 1)


def probe(root):
    # Проверку выполняет установленный EXE: сервер принимает только образ этой же копии.
    result = subprocess.run([str(root / EXE), "--archive-probe"], cwd=root,
                            timeout=55, creationflags=0x08000000)
    if result.returncode:
        raise OSError(f"Ядро не подтвердило готовность (код {result.returncode}).")


def probe_main():
    from service import client
    deadline = time.monotonic() + 32
    while time.monotonic() < deadline:
        connection = client.connect()
        if connection is not None:
            connection.close()
            return 0
        time.sleep(0.25)
    return 3


@contextmanager
def probe_event(nonce):
    """Пользователь даёт администратору только право ожидания результата проверки."""
    from service import winapi
    sid = winapi.current_sid()
    sa, descriptor = winapi.security_attributes(f"D:P(A;;GA;;;{sid})(A;;0x100000;;;BA)")
    try:
        handle = winapi.k32().CreateEventW(ctypes.byref(sa), True, False, "Local\\StretchBIT-Probe-" + nonce)
        error = ctypes.get_last_error()
    finally:
        winapi.k32().LocalFree(descriptor)
    if not handle:
        raise ctypes.WinError(error)
    try:
        if error == 183:
            raise OSError("Идентификатор проверки уже занят")
        yield handle
    finally:
        winapi.close(handle)


def signal_probe(handle):
    from service import winapi
    kernel = winapi.k32()
    kernel.SetEvent.argtypes = [ctypes.c_void_p]
    if not kernel.SetEvent(handle):
        raise ctypes.WinError(ctypes.get_last_error())


def run_limited_cleanup(nonce):
    """Только собственная ограниченная половина UAC. Нет токена — сохраняем профиль."""
    from ctypes import wintypes
    from service import elevate, winapi
    if not winapi.full_elevation():
        return None
    linked = winapi._current_token_info(19)  # TokenLinkedToken
    if not linked:
        return None
    token = wintypes.HANDLE.from_buffer(linked).value
    try:
        kind = winapi._token_info(token, 18)  # TokenElevationTypeLimited
        sid = winapi.current_sid()
        if not kind or int.from_bytes(kind.raw[:4], "little") != 3 or not sid or winapi.token_sid(token) != sid:
            return None
        root = deployment.package_root()
        exe = str(root / EXE)
        args = ctypes.create_unicode_buffer(subprocess.list2cmdline(
            [exe, "--archive-remove", "--profile-only", nonce]))
        startup = winapi.STARTUPINFOW()
        startup.cb = ctypes.sizeof(startup)
        pi = winapi.PROCESS_INFORMATION()
        launch = winapi.advapi().CreateProcessWithTokenW
        launch.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
                           wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                           ctypes.POINTER(winapi.STARTUPINFOW), ctypes.POINTER(winapi.PROCESS_INFORMATION)]
        launch.restype = wintypes.BOOL
        if not launch(token, 0, exe, args, 0, None, str(root), ctypes.byref(startup), ctypes.byref(pi)):
            return None
    finally:
        winapi.close(token)
    winapi.close(pi.hThread)
    if winapi.k32().WaitForSingleObject(pi.hProcess, 45000) != 0:
        winapi.close(pi.hProcess)
        raise OSError("Не завершилась очистка пользовательского профиля.")
    return elevate.exit_code(pi.hProcess)


def publish_request(stage, name, value):
    # Пользователь опрашивает каталог. Показываем запрос только после выдачи права чтения.
    path = stage / (name + ".tmp")
    programfiles.write_new(path, str(value).encode("ascii"))
    programfiles.publish_acl(path)
    path.rename(stage / name)


def wait_for_user(stage, index):
    from service import winapi
    kernel = winapi.k32()
    kernel.OpenEventW.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_wchar_p]
    kernel.OpenEventW.restype = ctypes.c_void_p
    name = "Local\\StretchBIT-Probe-" + stage.name.removeprefix("StretchBIT-maint-")
    handle = kernel.OpenEventW(0x100000, False, name)
    if not handle:
        raise OSError("Исходный процесс мастера недоступен.")
    try:
        publish_request(stage, "probe-user", index)
        if kernel.WaitForSingleObject(handle, 65000) != 0:
            raise OSError("Пользовательский процесс не подтвердил подключение ядра.")
    finally:
        winapi.close(handle)


def detach(root):
    """AMSI и серверы других редакций могут быть общими."""
    from scanner import amsi
    image = os.path.normcase(str(root / EXE))
    if image in {os.path.normcase(path) for path in amsi.registered_servers()}:
        amsi.uninstall(forget=False, server=image)
