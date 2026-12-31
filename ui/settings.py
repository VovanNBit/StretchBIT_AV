import json
import csv
import io
import os
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

from PySide6.QtCore import QSettings

import appinfo
import userdata

try:
    import winreg
except ImportError:  # не Windows
    winreg = None

ORG, APP = "StudyAV", "myav"  # прежнее место настроек в реестре (для переноса и уборки)
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "StudyAV"
EXPLORER_KEY = r"Software\Classes\*\shell\StretchBIT"
LEGACY_EXPLORER_KEY = r"Software\Classes\*\shell\StudyAV"  # пункт меню прежних версий
PROJECT_DIR = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "startup/autostart": False,     # автозапуск всей программы (задание входа: по умолчанию
                                    # только возврат сети после VPN — --recover-network)
    "advanced/warned": False,       # предупреждение при первом открытии доп. настроек уже было
    "vpn/autostart": False,         # подключать VPN вместе с программой (профиль автоподключения)
    "vpn/xray_path": "",            # xray.exe (пусто — искать самостоятельно, vpn/xray.py)
    "vpn/singbox_path": "",         # sing-box.exe (пусто — искать самостоятельно, vpn/singbox.py)
    "vpn/proxy_backup": "",         # прежний системный прокси, пока VPN его подменяет
    "vpn/ip_mode": "ipv4",          # ipv4 | prefer_ipv6 | ipv6 (vpn/xray.IP_MODES)
    "vpn/block_quic": True,         # QUIC (UDP 443) блокируется — браузеры переходят на TCP
    "vpn/block_udp": False,         # весь UDP блокируется (DNS через сервер — по TCP)
    "vpn/dns_server": "1.1.1.1",    # DNS через сервер VPN (режим TUN)
    "vpn/rules_direct": "",         # свои правила: домены, IP/CIDR, geosite:, geoip: — по строке
    "vpn/rules_proxy": "",
    "vpn/rules_block": "",
    "vpn/cert_blocked": "",         # сайты с подменённым сертификатом (до разрешения)
    "vpn/cert_watch": True,         # проверять сертификаты сайтов во время подключения
    "vpn/last_profile": "",         # последний подключённый профиль (выбирается при открытии)
    # vpn/route_ru, block_ads, block_quic, block_udp, rules_* — прежние настройки маршрутизации:
    # с профилями (vpn/routing.py) только переносятся в Default при первом запуске
    "vpn/route_ru": True,           # российские сайты напрямую (vpn/xray.apply_options)
    "vpn/block_ads": False,         # реклама и трекеры блокируются
    "vpn/routing_profile": "default",  # выбранный профиль маршрутизации (vpn/routing.py)
    "vpn/strict_route": True,       # строгая маршрутизация sing-box (TUN): фильтры WFP
    "vpn/mux": False,               # Mux (не с flow=xtls-rprx-vision)
    "vpn/fragment": False,          # фрагментация ClientHello до сервера (обход DPI)
    "vpn/direct_apps": "",          # программы напрямую, мимо VPN (пути, по строке; TUN)
    "vpn/socks_enabled": True,      # локальный SOCKS5-прокси для программ (127.0.0.1)
    "vpn/socks_port": 2082,
    "vpn/http_enabled": False,      # локальный HTTP-прокси для программ (127.0.0.1)
    "vpn/http_port": 2081,
    "vpn/killswitch": True,         # интернет только через VPN (брандмауэр Windows / прокси)
    "vpn/killswitch_backup": "",    # прежние действия брандмауэра, пока блокировка включена
    "vpn/dns_backup": "",           # прежний DNS адаптеров, пока VPN его подменяет
    "general/block_exit": False,    # запрет выхода из программы (кроме диспетчера задач)
    "general/on_top": False,        # окна поверх остальных
    "lock/restore_point": True,     # запреты из дополнительных настроек (ui/access.py)
    "lock/sfc_dism": True,
    "lock/memory": True,
    "lock/usb": True,               # инструмент «USB-накопители» (защита флешек работает всегда)
    "lock/autoruns": False,         # остальные инструменты по умолчанию разрешены
    "lock/file_analyzer": False,
    "lock/process_manager": False,
    "lock/link_check": False,
    "lock/password_leak": False,
    "lock/system_checks": False,
    "lock/journal": False,
    "lock/drivers": True,           # инструмент «Уязвимые драйверы» по умолчанию запрещён
    "lock/extensions": False,
    "lock/vpn": False,
    "protect/launch": True,         # контроль запуска программ (scanner/launchguard.py)
    "protect/stealer": True,        # защита от стилеров (toolbox/stealerguard.py)
    "protect/amsi": False,          # проверка скриптов через AMSI (scanner/amsi.py); нужна
                                    # регистрация провайдера с правами администратора
    "protect/pslog": True,          # журнал блоков скриптов PowerShell, событие 4104
                                    # (scanner/pslog.py): вторая линия после AMSI
    "protect/pslog_all": False,     # политика «записывать все блоки» (иначе — подозрительные)
    "protect/memwatch": True,       # внедрение кода в процессы (scanner/memwatch.py)
    "schedule/enabled": False,      # плановая проверка (scanner/schedule.py)
    "schedule/kind": "full",        # full | quick
    "schedule/period": "1w",        # 1w | 2w | 1m | 3m
    "schedule/time": "12:00",
    "schedule/last_run": 0.0,       # когда была последняя плановая проверка
    "schedule/postponed": 0.0,      # отложена до (секунды с 1970 года)
    "protect/decoys": True,         # ловушки для шифровальщиков вместе с защитой файлов
    "lock/protection": False,       # запрет выключать защиту файлов
    "lock/network": False,          # запрет выключать мониторинг сети
    "general/theme": "system",      # system | light | dark
    "scan/threshold": 7,            # порог эвристики PE (баллы)
    "scan/workers": 4,              # потоков при сканировании памяти
    "scan/mode": "balanced",        # режим проверки файлов: slow | balanced | fast
    "scan/ecores_only": False,      # проверка только на энергоэффективных ядрах
    "protect/selfguard": True,      # сторож: перезапуск после нештатного завершения
    "process/interval": 2,          # обновление диспетчера процессов, сек
    "stats/last_scan": "",
    "db/last_update": 0.0,          # время последнего обновления баз (секунды с 1970 года)
    "db/sources": "",
    "db/partial": 0.0,              # когда обновилась только часть источников
    "update/last_check": 0.0,       # последняя проверка выпуска программы (updatecheck.py)
    "update/skipped": "",           # версия, которую пользователь решил пропустить
    "update/shown": "",             # версия, которую уже обрабатывали (чтобы не каждые 5 минут)
    "update/pending": "",           # «1»/«0»: было ли окно в трее перед установкой (возврат после)
    "update/target": "",            # версия, для которой запущен установщик
    "privacy/eula_revision": "",    # SHA-256 явно принятого текста, изменение требует нового согласия
    "privacy/essential_since": 0,
    "privacy/essential_disabled": False,
    "privacy/technical_since": 0,   # срок общей отметки, -1 при отказе, 0 без общего разрешения
    "support/extra_since": 0,
    "support/vpn_since": 0,
    "support/revision": "",
    "support/extra": False,         # добровольная дополнительная диагностика
    "support/vpn": False,           # отдельное согласие на диагностику VPN
}


# Настройки, которыми вредонос без прав ослабил бы защиту или запустил свой код с правами
# администратора (путь к xray.exe, подключение VPN при запуске, выключенная защита, сняты
# запреты): settings.ini пишет любая программа пользователя. Они хранятся отдельно —
# secure_settings.json под trustseal (защищённая копия в %ProgramData%): файл, изменённый не
# программой, не действует, пока пользователь не решит при запуске (check_trust_files).
SECURE_PREFIXES = ("protect/", "lock/", "scan/", "support/")
SECURE_KEYS = {"startup/autostart", "vpn/autostart", "vpn/xray_path", "vpn/singbox_path",
               "vpn/killswitch", "vpn/direct_apps", "general/block_exit"}
_secure_lock = threading.RLock()
_secure_cache: tuple[bytes, dict] | None = None


def secure(key: str) -> bool:
    return key in SECURE_KEYS or key.startswith(SECURE_PREFIXES)


def _typed(value, default):
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    try:
        return type(default)(value)
    except (TypeError, ValueError):
        return default


def _secure_data() -> dict:
    """Перенос из settings.ini допустим лишь при первом создании защищённых настроек."""
    global _secure_cache
    import trustseal
    path = userdata.SECURE_SETTINGS_FILE
    with _secure_lock:
        if not path.exists() and trustseal.can_import_legacy(path):
            ini = store()
            data = {k: _typed(ini.value(k), DEFAULTS[k]) for k in DEFAULTS
                    if secure(k) and ini.contains(k)}
            _write_secure(data)  # Однократно завершить перенос даже для пустого INI.
        raw = trustseal.read(path)
        if _secure_cache is not None and _secure_cache[0] == raw:
            return _secure_cache[1]
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        _secure_cache = (raw, data)
        return data


def _write_secure(data: dict) -> None:
    import trustseal
    path = userdata.SECURE_SETTINGS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True),
                   encoding="utf-8")
    os.replace(tmp, path)
    trustseal.saved(path)


class _SharedSettings:
    """Один QSettings на всю программу, обращения из любых потоков — под блокировкой.

    Раньше (до 15.11.2026) был свой QSettings на каждый поток (threading.local). QSettings —
    это QObject: созданный в потоке Python, он привязан к нему, и Qt заводит для такого потока
    служебный объект (QAdoptedThread). Поток заканчивался, его QSettings удалялся позже — и
    вместе с ним Qt удалял служебный объект умершего потока: «QWaitCondition: Destroyed while
    threads are still waiting», «QThreadStorage: entry 1 destroyed before end of thread», затем
    qFatal и аварийная остановка программы (три вылета 15.11.2026, Windows 10 и 11). Теперь
    объект один, создаётся и живёт в главном потоке (созданный в другом потоке — сразу
    переносится в главный), и никогда не удаляется до выхода."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._qs = QSettings(path, QSettings.Format.IniFormat)
        if threading.current_thread() is not threading.main_thread():
            from PySide6.QtCore import QCoreApplication
            app = QCoreApplication.instance()
            if app is not None:  # переносить можно только из своего потока — он и есть
                self._qs.moveToThread(app.thread())

    def value(self, key: str, default=None, type=None):  # noqa: A002 — как у QSettings
        with self._lock:
            if type is None:
                return self._qs.value(key, default)
            return self._qs.value(key, default, type=type)

    def setValue(self, key: str, value) -> None:  # noqa: N802 — как у QSettings
        with self._lock:
            self._qs.setValue(key, value)

    def remove(self, key: str) -> None:
        with self._lock:
            self._qs.remove(key)

    def contains(self, key: str) -> bool:
        with self._lock:
            return self._qs.contains(key)

    def allKeys(self) -> list[str]:  # noqa: N802 — как у QSettings
        with self._lock:
            return self._qs.allKeys()

    def sync(self) -> None:
        with self._lock:
            self._qs.sync()

    def fileName(self) -> str:  # noqa: N802 — как у QSettings
        return self._qs.fileName()


_shared: _SharedSettings | None = None
_shared_lock = threading.Lock()


def store() -> _SharedSettings:
    """settings.ini в папке конфигурации (userdata.py). ORG/APP — прежнее место в реестре:
    его переносит userdata.migrate и чистит удаление. Объект один на программу (см.
    _SharedSettings); новый — только если сменилась папка конфигурации (тесты)."""
    global _shared
    path = str(userdata.SETTINGS_FILE)
    with _shared_lock:
        if _shared is None or _shared.path != path:
            _shared = _SharedSettings(path)
        return _shared


def _diagnostics(data: dict) -> dict:
    """Общая отметка задаёт начальный выбор. Явный защищённый отказ важнее неё."""
    since = get("privacy/technical_since")
    revision = get("privacy/eula_revision")
    if since < 0:
        return {**data, "support/extra": False, "support/extra_since": 0,
                "support/vpn": False, "support/vpn_since": 0}
    if not since or not revision:
        return data
    explicit = data.get("support/revision")
    if explicit and not _typed(data.get("support/extra"), False):
        return data
    # После возврата к старой редакции не оживлять прежний срок и разрешение VPN.
    if explicit == revision and _typed(data.get("support/extra_since"), 0) >= since:
        return data
    return {**data, "support/revision": revision, "support/extra": True, "support/extra_since": since,
            "support/vpn": False, "support/vpn_since": 0}


def get(key: str):
    # Старые профили могли отключить эти компоненты до удаления переключателей.
    if key in ("protect/launch", "protect/stealer", "protect/decoys"):
        return True
    default = DEFAULTS[key]
    if secure(key):
        data = _secure_data()
        if key.startswith("support/"):
            data = _diagnostics(data)
        return _typed(data[key], default) if key in data else default
    return store().value(key, default, type=type(default))


def set_diagnostics(kind: str, enabled: bool, revision: str, since: int) -> None:
    """Флаг и начало интервала меняются одной записью защищённых настроек."""
    if kind not in ("extra", "vpn"):
        raise ValueError("Неизвестная категория")
    with _secure_lock:
        data = dict(_diagnostics(_secure_data()))
        if data.get("support/revision") != revision:
            data.update({"support/revision": revision, "support/extra": False, "support/vpn": False})
        if kind == "vpn" and not data.get("support/extra"):
            raise ValueError("Сначала включите дополнительные сводки")
        data["support/" + kind] = enabled
        data["support/" + kind + "_since"] = since if enabled else 0
        if kind == "extra":
            data.update({"support/vpn": False, "support/vpn_since": 0})
        _write_secure(data)
        if kind == "extra":
            set_("privacy/technical_since", 0 if enabled else -1)


def set_(key: str, value) -> None:
    if secure(key):
        with _secure_lock:
            data = dict(_secure_data())
            data[key] = value
            _write_secure(data)
        if key == "startup/autostart":
            from archive_user import preferences
            choice = preferences()
            if choice:
                store().setValue("startup/changed_after_zip", choice["id"])
        store().remove(key)  # прежнее место — чтобы не путало
        return
    store().setValue(key, value)


KEEP_ON_RESET = ("stats/last_scan", "db/last_update", "db/partial", "db/sources", "schedule/last_run", "advanced/warned",
                 "privacy/eula_revision", "privacy/essential_since", "privacy/essential_disabled",
                 "privacy/technical_since")


def reset() -> None:
    settings = store()
    for key in DEFAULTS:
        if key not in KEEP_ON_RESET:
            settings.remove(key)
    with _secure_lock:
        # Сброс не должен отменять отказ, в том числе из старого профиля.
        data = _secure_data()
        if data.get("support/revision") and not _typed(data.get("support/extra"), False):
            set_("privacy/technical_since", -1)
        _write_secure({})


# ---------- автозапуск вместе с Windows ----------
TASK_NAME = "StretchBIT"
LEGACY_TASK = "StudyAV"  # задание прежних версий: заменяется новым


def _startup_app_key() -> str:
    from diag import edition
    return "StretchBIT-test" if edition.is_test() else "StretchBIT"


def machine_startup_command() -> str:
    """Установщик регистрирует этот лёгкий вход для всех пользователей, без runas."""
    return f'"{sys.executable}" --session-start'


def machine_startup_current() -> bool:
    if winreg is None or not getattr(sys, "frozen", False):
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value = winreg.QueryValueEx(key, _startup_app_key())[0]
        return isinstance(value, str) and value.casefold() == machine_startup_command().casefold()
    except OSError:
        return False


def autostart_gui_enabled() -> bool:
    """Личный выбор имеет приоритет над исходным выбором администратора установки."""
    from archive_user import preferences
    choice = preferences()
    if choice is not None:
        return bool(choice["flags"] & 1)
    if store().contains("startup/autostart"):
        return bool(get("startup/autostart"))
    if winreg is not None and getattr(sys, "frozen", False):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                rf"Software\{_startup_app_key()}\Startup", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                return bool(winreg.QueryValueEx(key, "GuiEnabled")[0])
        except OSError:
            pass
    return False


def user_task_name() -> str:
    """Отдельное задание для SID пользователя, не для учётной записи UAC-администратора."""
    from service.winapi import current_sid
    sid = current_sid()
    if not sid:
        raise OSError("Не удалось определить пользователя автозапуска")
    return f"{TASK_NAME}-{sid}"


def _autostart_parts() -> tuple[str, str]:
    """(программа, аргументы) для задания планировщика. По умолчанию — лёгкий возврат сети
    после сбоя VPN (--recover-network); при включённом автозапуске всей программы — она целиком."""
    args = "--autostart" if autostart_gui_enabled() else "--recover-network"
    if getattr(sys, "frozen", False):
        return sys.executable, args
    pythonw = Path(sys.executable).with_name("pythonw.exe")  # без окна консоли
    interpreter = pythonw if pythonw.exists() else Path(sys.executable)
    return str(interpreter), f'"{PROJECT_DIR / "gui.py"}" {args}'


def _xml_escape(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def task_xml(user: str) -> str:
    """Задание: при входе пользователя, БЕЗ повышения прав GUI, без ограничения
    по времени и без остановки при работе от батареи (у задания по умолчанию — 3 дня и
    «только от сети»: антивирус на ноутбуке не запустился бы)."""
    exe, args = _autostart_parts()
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{_xml_escape(appinfo.APP_NAME)}: защита при входе в Windows</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{_xml_escape(user)}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{_xml_escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
  </Settings>
  <Actions Context="Author"><Exec><Command>{_xml_escape(exe)}</Command><Arguments>{_xml_escape(args)}</Arguments><WorkingDirectory>{_xml_escape(str(PROJECT_DIR))}</WorkingDirectory></Exec></Actions>
</Task>
"""


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, text=True,
                          encoding="oem", errors="replace",  # вывод консоли — в кодировке OEM
                          creationflags=0x08000000)  # CREATE_NO_WINDOW


def autostart_enabled() -> bool:
    if sys.platform != "win32":
        return False
    return _schtasks("/Query", "/TN", user_task_name()).returncode == 0


def autostart_current() -> bool:
    """Задание есть и запускает именно эту копию программы (папку могли перенести) в
    правильном режиме (лёгкий возврат сети --recover-network или вся программа --autostart)."""
    if machine_startup_current():
        return True
    result = _schtasks("/Query", "/TN", user_task_name(), "/XML")
    if result.returncode != 0:
        return False
    exe, args = _autostart_parts()
    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError:
        return False
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    def value(path):
        return root.findtext(path, default="", namespaces=ns)
    from service.winapi import current_sid
    sid = current_sid()
    return (bool(sid) and value("t:Principals/t:Principal/t:UserId") == sid
            and value("t:Triggers/t:LogonTrigger/t:UserId") == sid
            and value("t:Principals/t:Principal/t:RunLevel") == "LeastPrivilege"
            and value("t:Principals/t:Principal/t:LogonType") == "InteractiveToken"
            and value("t:Actions/t:Exec/t:Command").casefold() == exe.casefold()
            and value("t:Actions/t:Exec/t:Arguments") == args
            and value("t:Actions/t:Exec/t:WorkingDirectory").casefold() ==
            str(PROJECT_DIR).casefold())


def set_autostart(enabled: bool) -> None:
    r"""Собственное интерактивное задание без повышения прав.
    Старый способ — значение в HKCU\...\Run — убирается."""
    if sys.platform != "win32":
        raise OSError("Автозапуск поддерживается только в Windows")
    _remove_run_value()
    if enabled and machine_startup_current():
        # У установленной копии уже есть вход для всех SID. Удаляем собственное
        # прежнее задание, чтобы не выполнять вход дважды; чужие задания не трогаем.
        if autostart_enabled():
            result = _schtasks("/Delete", "/TN", user_task_name(), "/F")
            if result.returncode != 0:
                raise OSError("Не удалось убрать прежнее задание пользователя")
        return
    if _schtasks("/Query", "/TN", LEGACY_TASK).returncode == 0:
        _schtasks("/Delete", "/TN", LEGACY_TASK, "/F")
    if not enabled:
        if autostart_enabled():
            result = _schtasks("/Delete", "/TN", user_task_name(), "/F")
            if result.returncode != 0:
                raise OSError((result.stderr or result.stdout).strip())
        return
    import tempfile
    from service.winapi import current_sid
    user = current_sid()
    if not user:
        raise OSError("Не удалось определить пользователя автозапуска")
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False,
                                     encoding="utf-16") as f:
        f.write(task_xml(user))
        xml_path = f.name
    try:
        result = _schtasks("/Create", "/TN", user_task_name(), "/XML", xml_path, "/F")
    finally:
        os.unlink(xml_path)
    if result.returncode != 0:
        raise OSError((result.stderr or result.stdout).strip() or
                       "не удалось создать задание текущего пользователя")


def ensure_autostart() -> None:
    """Задание пользователя есть всегда (возврат сети после сбоя VPN), а его режим
    зависит от настройки «автозапуск всей программы» (startup/autostart): выключена — лёгкий
    --recover-network, включена — вся программа (--autostart)."""
    try:
        if _schtasks("/Query", "/TN", LEGACY_TASK).returncode == 0:
            # задание со старым названием: убрать, а при включённой настройке создать новое
            _schtasks("/Delete", "/TN", LEGACY_TASK, "/F")
    except OSError:
        pass
    try:
        if machine_startup_current():
            set_autostart(True)
            return
        if not autostart_current():
            set_autostart(True)
    except OSError:
        pass  # например, планировщик запрещён политикой: повторим при следующем запуске


def remove_install_autostart(archive_root: Path | None = None) -> None:
    """Удалять только задания целевой копии, включая вызов из внешнего ZIP-мастера."""
    if archive_root is None and machine_startup_current():
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            # Повторно проверить под тем же открытым ключом: не удалить запись другой копии.
            if winreg.QueryValueEx(key, _startup_app_key())[0].casefold() == \
                    machine_startup_command().casefold():
                winreg.DeleteValue(key, _startup_app_key())
    result = _schtasks("/Query", "/FO", "CSV", "/NH")
    if result.returncode != 0:
        raise OSError("Не удалось прочитать задания автозапуска")
    exe, _args = _autostart_parts()
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    for row in csv.reader(io.StringIO(result.stdout)):
        if not row:
            continue
        name = row[0].lstrip("\\")
        if name not in (TASK_NAME, LEGACY_TASK) and not name.startswith(TASK_NAME + "-S-"):
            continue
        task = _schtasks("/Query", "/TN", name, "/XML")
        if task.returncode != 0:
            continue
        try:
            root = ET.fromstring(task.stdout)
        except ET.ParseError:
            continue
        command = root.findtext("t:Actions/t:Exec/t:Command", "", ns)
        working = root.findtext("t:Actions/t:Exec/t:WorkingDirectory", "", ns)
        if archive_root is not None:
            matches = (Path(command) == archive_root / "StretchBIT.exe"
                       and Path(working) in (archive_root, archive_root / "app"))
        else:
            matches = command.casefold() == exe.casefold() and working.casefold() == str(PROJECT_DIR).casefold()
        if matches:
            deleted = _schtasks("/Delete", "/TN", name, "/F")
            if deleted.returncode != 0:
                raise OSError(f"Не удалось удалить задание {name}")


def _remove_run_value() -> None:
    if winreg is None:
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_NAME)
    except OSError:
        pass


def ensure_explorer_menu() -> None:
    """Пункт «Проверить в ...» в меню файлов включён всегда (настройки больше нет)."""
    try:
        for path in (LEGACY_EXPLORER_KEY + r"\command", LEGACY_EXPLORER_KEY):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except OSError:
                pass
        if not explorer_menu_enabled() or not explorer_current():
            set_explorer_menu(True)
    except OSError:
        pass


def explorer_current() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, EXPLORER_KEY + r"\command") as key:
            return winreg.QueryValueEx(key, "")[0] == _analyze_command()
    except OSError:
        return False


def _analyze_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --analyze "%1"'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    interpreter = pythonw if pythonw.exists() else Path(sys.executable)
    return f'"{interpreter}" "{PROJECT_DIR / "gui.py"}" --analyze "%1"'


def explorer_menu_enabled() -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, EXPLORER_KEY + r"\command"):
            return True
    except OSError:
        return False


def set_explorer_menu(enabled: bool) -> None:
    """Пункт контекстного меню файлов в Проводнике (только для текущего пользователя)."""
    if winreg is None:
        raise OSError("Пункт меню поддерживается только в Windows")
    if enabled:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, EXPLORER_KEY, 0,
                                winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f"Проверить в {appinfo.SHORT_NAME}")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, EXPLORER_KEY + r"\command", 0,
                                winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, _analyze_command())
    else:
        for path in (EXPLORER_KEY + r"\command", EXPLORER_KEY):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except FileNotFoundError:
                pass
