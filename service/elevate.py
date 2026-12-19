r"""Совместимый запуск отдельного инструмента по явному запросу UAC.

Основной маршрут привилегированных действий — ограниченный backend-брокер;
обычные окна открываются в исходном GUI. Здесь сохраняется отдельный admin-процесс,
но интерактивные SYSTEM-окна и старый повышенный откат локального журнала запрещены.

    StretchBIT.exe --tool <recovery|autoruns|drivers|processes> [--tab N] — окно инструмента
    StretchBIT.exe --undo <id записи журнала>                     — отказ (код 5)

При вводе credentials другой учётной записи процесс инструмента принадлежит ей.
Главное окно остаётся у исходного пользователя: его AppData/DPAPI не подменяются.
Разрешённые вкладки передаются отдельно; общие карантин/журнал защиты — у службы.
"""
import ctypes
import os
import sys
from ctypes import wintypes

TOOLS = ("recovery", "autoruns", "drivers", "processes")
CAPABILITIES = ("memory", "restore", "sfc", "checks")
RECOVERY_ACTIONS = {
    "create": "restore", "enable-protection": "restore", "check": "checks",
    "command:sfc_verify": "sfc", "command:sfc_scan": "sfc", "command:dism_check": "sfc",
    "command:dism_scan": "sfc", "command:dism_restore": "sfc",
}
ERROR_CANCELLED = 1223
SEE_MASK_NOCLOSEPROCESS = 0x40
SW_SHOWNORMAL = 1
STILL_ACTIVE = 259


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]


def wanted(name: str) -> bool:
    """Права нужны инструменту независимо от наличия службы защиты."""
    from trustseal import is_admin
    return name in TOOLS and not is_admin()


def _uac_prompts_enabled(*, other_account: bool) -> bool:
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        enabled, kind = winreg.QueryValueEx(key, "EnableLUA")
        name = "ConsentPromptBehaviorUser" if other_account else "ConsentPromptBehaviorAdmin"
        behavior, mode = winreg.QueryValueEx(key, name)
    modes = (1, 3) if other_account else (1, 2, 3, 4, 5)
    return kind == mode == winreg.REG_DWORD and enabled == 1 and behavior in modes


def interactive_elevation(info: dict) -> bool:
    """Решает только вопрос о повторном окне. Данные заявки получены от ядра.

    При вводе учётных данных администратора SID меняется, сеанс Windows остаётся тем же.
    Владелец операции всегда определяется ядром по исходной заявке.
    """
    from service import winapi
    try:
        sid = winapi.current_sid()
        session = winapi.session_of(os.getpid())
        requester = info.get("requester")
        if not sid or not isinstance(requester, str) or not requester or session <= 0 or \
                type(info.get("session")) is not int or session != info["session"]:
            return False
        other_account = sid != requester
        return (other_account or winapi.full_elevation()) and _uac_prompts_enabled(
            other_account=other_account)
    except OSError:
        return False  # Без подтверждённого контекста сохраняем явный вопрос.


def command(args: list[str]) -> tuple[str, str]:
    """(программа, параметры): собранная — StretchBIT.exe, из исходников — python gui.py."""
    import subprocess
    if getattr(sys, "frozen", False):
        return sys.executable, subprocess.list2cmdline(args)
    gui = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "gui.py")
    return sys.executable, subprocess.list2cmdline([gui, *args])


def start(args: list[str]):
    """Запуск с правами. Дескриптор процесса или None (окно UAC закрыли «Нет»)."""
    if sys.platform != "win32":
        return None
    if getattr(sys, "frozen", False):
        import deployment
        import winacl
        root = deployment.package_root()
        if not winacl.admin_only(sys.executable)[0] or (
                not deployment.installed_with_service(root) and (
                    not deployment.ready(root) or not root.is_relative_to(deployment.program_files()))):
            raise PermissionError("Сначала настройте защищённую копию программы обычным запуском")
    exe, params = command(args)
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.lpVerb, info.lpFile, info.lpParameters = "runas", exe, params
    info.lpDirectory = os.getcwd()
    info.nShow = SW_SHOWNORMAL
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            return None
        raise OSError(err, f"не удалось запустить с правами администратора ({err})")
    return info.hProcess


def exit_code(handle) -> int | None:
    """Код завершения процесса или None, пока он работает."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    code = wintypes.DWORD()
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    if not k32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value == STILL_ACTIVE:
        return None
    k32.CloseHandle(handle)
    return code.value


def tool_arguments(name: str, tab: int = 0, *, allowed=(), action: str | None = None) -> list[str]:
    """Только известный инструмент, разрешения интерфейса и фиксированные действия."""
    if name not in TOOLS or any(cap not in CAPABILITIES for cap in allowed):
        raise ValueError("Неизвестный инструмент или разрешение")
    if action is not None and (name != "recovery" or action not in RECOVERY_ACTIONS):
        raise ValueError("Неизвестное действие инструмента")
    args = ["--tool", name] + (["--tab", str(int(tab))] if tab else [])
    args += [f"--allow-{cap}" for cap in allowed]
    if action:
        args += ["--action", action]
    return args


def open_tool(name: str, tab: int = 0, *, allowed=(), action: str | None = None) -> bool:
    """True — инструмент открыт процессом с правами; False — пользователь отказался."""
    args = tool_arguments(name, tab, allowed=allowed, action=action)
    handle = start(args)
    if handle is None:
        return False
    ctypes.WinDLL("kernel32").CloseHandle(handle)
    return True


# ---------- процесс с правами ----------
def _connect_service() -> None:
    from service import client, remote
    svc = client.connect()
    if svc is not None:
        remote.install(svc)


def run_tool(argv: list[str], *, system: bool = False) -> int:
    """--tool: одно окно инструмента; программа завершается, когда его закрыли."""
    if system:
        return 5
    name = argv[argv.index("--tool") + 1] if argv.index("--tool") + 1 < len(argv) else ""
    if name not in TOOLS:
        return 2
    from trustseal import is_admin
    if not is_admin():
        return 5  # не изображать успешное повышение прав при прямом запуске --tool
    tab = 0
    if "--tab" in argv:
        try:
            tab = int(argv[argv.index("--tab") + 1])
        except (ValueError, IndexError):
            tab = 0
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import QTimer

    from ui import settings as cfg
    from ui import theme
    app = QApplication.instance() or QApplication(sys.argv)
    theme.apply_theme(app, cfg.get("general/theme"))
    _connect_service()
    from diag.log import get
    get("service").info("Инструмент с правами: %s", name)
    if name == "recovery":
        from recovery.window import RecoveryWindow
        window = RecoveryWindow()
        window.set_allowed("--allow-restore" in argv, "--allow-sfc" in argv,
                           "--allow-checks" in argv)
        window.tabs.setTabVisible(3, False)  # HKCU-ассоциации меняются в исходном GUI, не у UAC-админа
        window.show_tab(tab)
        action = argv[argv.index("--action") + 1] if "--action" in argv and \
            argv.index("--action") + 1 < len(argv) else None
        if "--action" in argv:
            capability = RECOVERY_ACTIONS.get(action)
            if capability is None or f"--allow-{capability}" not in argv:
                window.deleteLater()
                return 2
            if action.startswith("command:"):
                key = action.partition(":")[2]  # только фиксированный ключ COMMANDS
                QTimer.singleShot(0, lambda: window.start_command(key))
            else:
                callback = {"create": window.create_restore_point,
                            "enable-protection": window.enable_protection,
                            "check": window.run_system_check}[action]
                QTimer.singleShot(0, callback)  # подтверждения остаются в самом окне
    elif name == "autoruns":
        from autoruns.window import AutorunsWindow
        window = AutorunsWindow()
    elif name == "drivers":
        from toolbox.driverswindow import DriversWindow
        window = DriversWindow()
    else:
        from processmanager.window import ProcessWindow
        window = ProcessWindow()
        window.set_memory_allowed("--allow-memory" in argv)
    window.setWindowTitle(window.windowTitle() + " — с правами администратора")
    window.show()
    return app.exec()


def needs_admin(error: BaseException) -> bool:
    """Отмена не удалась из-за прав (окно без прав администратора)."""
    text = str(error)
    return isinstance(error, PermissionError) or getattr(error, "winerror", 0) == 5 or any(
        s in text for s in ("Access is denied", "Отказано в доступе", "0x80070005",
                            "прав администратора", "Нет прав"))


def run_undo(argv: list[str]) -> int:
    """Старый --undo отклоняется; откат выполняет scoped backend-маршрут."""
    # Старый helper загружал профиль UAC-администратора и исполнял локальный журнал.
    # Теперь только исходный GUI + подписанный scoped legacy-пакет backend.
    return 5
