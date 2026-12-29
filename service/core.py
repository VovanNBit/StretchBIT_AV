r"""Ядро службы: защита файлов (monitor.RealtimeMonitor), карантин, журнал защиты и белый
список, защиты с правами (service/guards.py: контроль запуска, стилеры, AMSI, журнал
PowerShell, датчики DNS и TLS), брандмауэр, журнал действий службы с откатом и ядра VPN
(service/vpnhost.py) — с правами системы, по запросам интерфейса через канал
(service/pipeserver.py).

Данные службы — %ProgramData%\StretchBIT[-test]\service (запись только системе и
администраторам): config.json (включена ли защита, папки пользователей по SID, запрет
выключения), journal\threats.json (журнал защиты), whitelist.json. Карантин и базы — в папке
программы, как раньше. Папка конфигурации пользователя (%APPDATA%) не читается.

Права операций — service/protocol.py (OPS). При lock_protection ослабление требует
администратора Windows. Для остановки защиты и датчиков допускается временный доступ
StretchBIT. Остальные проверки прав Windows сохраняются.
"""
import json
import os
import re
import sys
import threading
import feedstate
import time
import uuid
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from service import protocol
from service.pipeserver import Client

EVENTS_KEEP = 2000
EVENTS_PER_CALL = 500
MAX_FOLDERS = 32
MAX_WAIT = 5.0
LISTEN_FRESH = 15.0   # с: окно опрашивало события не раньше — оно открыто и увидит тревогу
WAKE_PAUSE = 60.0     # с: не запускать окно в одном сеансе чаще
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
DATA_ENV = "STRETCHBIT_SERVICE_DIR"   # тесты: папка данных ядра (только из исходников)


class Refused(PermissionError):
    """Запрещено настройкой службы (ослабление защиты при lock_protection)."""


class NeedAdmin(PermissionError):
    """Операция только для клиента с правами администратора."""


def data_dir() -> Path:
    """Папка данных службы. Из исходников — cache/service-dev (или STRETCHBIT_SERVICE_DIR);
    в собранной программе — защищённая папка в ProgramData, закрытая от пользователей
    целиком (журнал защиты с путями файлов всех пользователей)."""
    if not getattr(sys, "frozen", False):
        if os.environ.get(DATA_ENV):
            return Path(os.environ[DATA_ENV])
        return Path("cache/service-dev").resolve()
    import trustseal
    folder = trustseal.ensure_root() / "service"
    import privatefiles
    privatefiles.protect_directory(folder, recursive=True, system_only=True)
    return folder


def user_profiles() -> list[Path]:
    """Папки профилей учётных записей людей (S-1-5-21-...) из реестра ProfileList."""
    if sys.platform != "win32":
        return []
    import winreg
    out = []
    key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                if not sid.startswith("S-1-5-21-"):
                    continue
                try:
                    with winreg.OpenKey(key, sid) as sub:
                        raw = winreg.QueryValueEx(sub, "ProfileImagePath")[0]
                except OSError:
                    continue
                folder = Path(os.path.expandvars(raw))
                if folder.is_dir():
                    out.append(folder)
    except OSError:
        return out
    return out


def profiles_by_recency() -> list[tuple[Path, int]]:
    """Профили пользователей от недавно заходившего к давнему: (папка, время загрузки
    профиля FILETIME). По ProfileLoadTimeHigh/Low из ProfileList — так видно, какими
    учётными записями пользуются чаще и их папки защищаются в первую очередь."""
    if sys.platform != "win32":
        return []
    import winreg
    key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                if not sid.startswith("S-1-5-21-"):
                    continue
                try:
                    with winreg.OpenKey(key, sid) as sub:
                        raw = winreg.QueryValueEx(sub, "ProfileImagePath")[0]
                        try:
                            high = winreg.QueryValueEx(sub, "ProfileLoadTimeHigh")[0]
                            low = winreg.QueryValueEx(sub, "ProfileLoadTimeLow")[0]
                        except OSError:
                            high = low = 0  # отсутствие времени не исключает профиль из защиты
                except OSError:
                    continue
                folder = Path(os.path.expandvars(raw))
                if folder.is_dir():
                    out.append((folder, (int(high) << 32) | int(low)))
    except OSError:
        pass
    out.sort(key=lambda p: p[1], reverse=True)
    return out


def service_system_folders() -> list[tuple[Path, bool, bool]]:
    """Системные папки защиты для службы: у LocalSystem %APPDATA% и %TEMP% — профиль
    системы, поэтому папки автозагрузки и AppData берутся у каждого профиля пользователя."""
    from monitor import system_folders, user_key_folders
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    system_profile = os.path.join(windows, "system32", "config")
    result, seen = [], set()

    def add(folder: Path, recursive: bool, all_files: bool) -> None:
        key = os.path.normcase(str(folder))
        if key not in seen:
            seen.add(key)
            result.append((folder, recursive, all_files))

    for folder, recursive, all_files in system_folders():
        if not os.path.normcase(str(folder)).startswith(system_profile):
            add(folder, recursive, all_files)
    startup = Path("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    for profile, _load in profiles_by_recency():
        roaming, local = profile / "AppData" / "Roaming", profile / "AppData" / "Local"
        add(roaming / startup, True, True)
        add(roaming, True, False)
        add(local, True, False)
        # Одинаковый охват для всех: вход администратора не должен уменьшать защиту остальных.
        for folder, recursive, all_files in user_key_folders(profile):
            add(folder, recursive, all_files)
    return result


def _clean_folders(raw) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_FOLDERS:
        raise ValueError(f"папок — списком, не больше {MAX_FOLDERS}")
    out = []
    for item in raw:
        if not isinstance(item, str) or not item or len(item) > 1024 or "\0" in item:
            raise ValueError("неверная папка")
        path = os.path.normpath(item)
        if not os.path.isabs(path):
            raise ValueError(f"путь папки не полный: {item}")
        if path not in out:
            out.append(path)
    return out


class ServiceCore:
    """monitor_factory(folders, on_event) -> объект с start/stop/reload_bases — для тестов;
    по умолчанию RealtimeMonitor с системными папками всех профилей. auto_update —
    автообновление баз раз в сутки; по умолчанию только у настоящего монитора (тесты с
    подставным монитором не должны качать базы в папку проекта)."""

    def __init__(self, folder: Path | None = None,
                 monitor_factory: Callable[[list[str], Callable], Any] | None = None,
                 auto_update: bool | None = None, guard_factories: dict | None = None,
                 vpn_factory=None):
        self.folder = Path(folder or data_dir())
        self.folder.mkdir(parents=True, exist_ok=True)
        self.config_file = self.folder / "config.json"
        self.auto_update = monitor_factory is None if auto_update is None else auto_update
        self.monitor_factory = self._default_monitor if monitor_factory is None else monitor_factory
        self.boot = uuid.uuid4().hex[:8]
        self.config = self._load_config()
        from service.passwordauth import PasswordAuth
        self.password_auth = PasswordAuth(self.folder)
        self._lock = threading.RLock()
        self._cond = threading.Condition()
        self._events: deque = deque(maxlen=EVENTS_KEEP)
        self._seq = 0
        self._evicted_through = 0
        self._monitor = None
        self._run = 0
        self._status = "Защита файлов выключена."
        self._db_progress: float | None = None   # идёт обновление баз — доля готовности
        self._db_lock = threading.Lock()        # одно обновление баз за раз (фон и кнопка)
        self.server = None
        from diag.log import get
        self.log = get("service")
        from service.guards import GuardHost
        from service.vpnhost import VpnHost
        # подставной монитор (тесты) — и защиты подставные: настоящие ETW и AMSI не запускаются
        if guard_factories is None and monitor_factory is not None:
            guard_factories = {name: _NullGuard for name in
                               ("launch", "stealer", "amsi", "pslog", "memwatch", "dns",
                                "tls")}
        self._listeners: dict[int, float] = {}   # сеанс Windows → когда окно опрашивало события
        self._woken: dict[int, float] = {}       # сеанс → когда служба запускала в нём окно
        self.window_launcher = _launch_window    # (сеанс) → PID окна; тесты подменяют
        self.guards = GuardHost(self.emit_data, guard_factories, wake=self.wake_window)
        self.vpn = VpnHost(self.emit_data, self.folder, vpn_factory)
        from service.toolbroker import ToolBroker
        self.tool_broker = ToolBroker()
        self.tool_broker.operations.legacy_changed = self._legacy_changed

    def _legacy_changed(self, op):
        if op == "pslog_policy_restore":
            with self._lock:
                self.guards._stop("pslog")
                self.guards.apply(self._monitor is not None, self.config["guards"])

    # ---------- настройки ----------
    def _load_config(self) -> dict:
        try:
            data = json.loads(self.config_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        folders = data.get("folders")
        from service.guards import DEFAULTS, WITH_FILE_PROTECTION
        guards = data.get("guards") if isinstance(data.get("guards"), dict) else {}
        return {"enabled": bool(data.get("enabled", False)),
                "launcher_allowed": data.get("launcher_allowed", True) is True,
                "folders": folders if isinstance(folders, dict) else {},
                "lock_protection": bool(data.get("lock_protection", False)),
                "db_last_update": float(data.get("db_last_update", 0.0) or 0.0),
                "db_partial": float(data.get("db_partial", 0.0) or 0.0),
                "db_sources": feedstate.clean(data.get("db_sources")),
                "db_issues": [v[:80] for v in data["db_issues"][:24] if isinstance(v, str)]
                if isinstance(data.get("db_issues"), list) else [],
                "db_incomplete": bool(data.get("db_incomplete", data.get("db_partial") and
                                               data.get("db_partial") == data.get("db_last_update"))),
                "guards": {k: k in WITH_FILE_PROTECTION or bool(guards.get(k, v))
                           for k, v in DEFAULTS.items()}}

    def _save_config(self) -> None:
        tmp = self.config_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.config, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self.config_file)

    def all_folders(self) -> list[str]:
        out = []
        for folders in self.config["folders"].values():
            for f in folders:
                if f not in out:
                    out.append(f)
        return out

    # ---------- работа ----------
    def start(self, pipe: bool = True) -> None:
        """Запуск службы: канал, базы (автообновление раз в сутки — у окна без прав
        администратора нет доступа к папке баз) и, если защита была включена, защита
        файлов."""
        if self.auto_update:  # настоящая служба (не тест с подставным монитором)
            # первым делом — сеть: блокировка kill switch могла остаться после сбоя или
            # выключения питания, а защита файлов (правила YARA) на слабом ПК грузится
            # десятки секунд и отнимала бы процессор у возврата сети
            threading.Thread(target=self._recover_vpn, daemon=True, name="svc-vpn-recover").start()
        if self.config["enabled"]:
            with self._lock:
                self._start_monitor()
        if self.auto_update:
            self._start_db_updates()
        if pipe:
            self.start_pipe()

    def _recover_vpn(self) -> None:
        """Служба стартует после сбоя/выключения питания с включённым VPN: снять то, что
        перекрыло бы интернет — ядра без программы, kill switch, подмена DNS, системный
        прокси (selfguard.recover_network)."""
        from selfguard import recover_network
        try:
            report = recover_network()
        except Exception as e:  # noqa: BLE001 — отдельные шаги уже отчитались внутри
            report = [f"ошибка {e}"]
        for line in report:
            self.log.warning("VPN: после сбоя службы: %s", line)

    DB_CHECK_INTERVAL = 15 * 60  # с: как часто заглядываем в update_due (сам апдейт — по таймеру)
    DB_RETRY = 120               # с: обновление не удалось (сеть ещё не поднялась) — повтор
    DB_RETRIES = 5

    def _start_db_updates(self) -> None:
        self._db_stop = threading.Event()
        self._db_thread = threading.Thread(target=self._db_loop, daemon=True,
                                           name="svc-dbupdate")
        self._db_thread.start()

    def _db_loop(self) -> None:
        failed = 0
        while not self._db_stop.is_set():
            result = self.update_bases_if_due()
            # служба стартует раньше, чем Windows подключится к Wi-Fi: первая попытка при
            # загрузке или сразу после установки часто без сети (getaddrinfo failed, Windows 10
            # 14.11.2026) — повторить вскоре, а не через 15 минут
            failed = failed + 1 if result is False else 0
            retry = result is False and failed <= self.DB_RETRIES
            delay = self.DB_RETRY if retry else self.DB_CHECK_INTERVAL
            sources = self.config.get("db_sources", {})
            if feedstate.pending(sources):
                delay = min(delay, max(5, sources["next"] - time.time()))
            self._db_stop.wait(delay)

    def update_bases_if_due(self, now: float | None = None, force: bool = False, missing=False) -> bool | None:
        """Одна проверка: прошли UPDATE_INTERVAL (12 ч) — обновить базы; если часть
        источников не ответила — повторять через 15, 30, 60 и 240 минут. force — по кнопке
        «Обновить», не дожидаясь расписания. None — не пора, нет прав или уже идёт другое
        обновление; True/False — удалось ли (событие «db» уходит окнам)."""
        import updater
        now = time.time() if now is None else now
        if not updater.can_update():
            return None
        if not self._db_lock.acquire(blocking=False):  # фон или кнопка уже обновляют
            return None
        try:
            sources = self.config.get("db_sources", {})
            retry_due = feedstate.due(sources, now)
            if not force and retry_due is False:
                return None
            if missing or (not force and retry_due):
                return self._run_update(now, missing=True)
            if force or self._update_due(now):
                return self._run_update(now)  # LOLDrivers уже входит в полное обновление
            if not updater.drivers_need_refresh():
                return None
            # Миграция одного источника не сдвигает срок обновления остальных баз.
            try:
                ok = updater.update_drivers()
            except Exception:
                self.log.exception("LOLDrivers: не удалось обновить формат базы")
                return False
            if ok:
                self.log.info("LOLDrivers: база обновлена до формата с версиями и CVE")
            else:
                self.log.warning("LOLDrivers: обновление формата отложено, повторю позже")
            return ok
        finally:
            self._db_lock.release()

    def _update_due(self, now: float) -> bool:
        """Пора ли: прошли UPDATE_INTERVAL или пришло время докачать недокачанное."""
        import updater
        return updater.needs_update(self.config.get("db_last_update", 0.0), now,
                                    partial=self.config.get("db_partial", 0.0))

    def _run_update(self, now: float, missing=False) -> bool:
        import contextlib
        import io

        import updater
        self.log.info("Базы: начинаю автообновление%s",
                      " (баз на диске нет)" if updater.bases_missing() else "")
        output = io.StringIO()
        self._db_progress = 0.0   # окна показывают шкалу (op_status, события db_progress)
        self.emit("db", "start")
        previous = self.config.get("db_sources", {})
        sources = feedstate.clean(previous)
        issues = []

        def notify(data):
            self.emit("feed_trace", data=data)
            log = self.log.info if data.get("result") == "ok" else self.log.warning
            log("Источник: %s", data)
        try:
            with contextlib.redirect_stdout(output), updater.collect_issues() as issues, \
                    feedstate.run(previous, missing, notify) as sources:
                ok = updater.update_all(progress=self._log_db_step,
                                        fraction=self._report_db_progress)
        except Exception:  # noqa: BLE001 — сбой обновления не должен остановить службу
            ok = False
            self.log.exception("Базы: автообновление упало")
        finally:
            self._db_progress = None
        feedstate.complete(sources, ok)
        for line in output.getvalue().splitlines():   # раньше — только в service-stdout.log
            if line.strip():
                self.log.info("Базы: %s", line.strip()[:300])
        if ok is False:
            self.log.warning("Базы: не удалось обновить выбранные источники (причины выше)")
            with self._lock:
                self.config["db_sources"] = sources
                self.config["db_issues"] = issues
                self.config["db_partial"] = now   # не долбить чаще RETRY_INTERVAL
                self._save_config()
            self.emit("db", "fail", data={"issues": issues, "sources": sources})
            return False
        with self._lock:
            self.config["db_sources"] = sources
            self.config["db_issues"] = issues
            self.config["db_last_update"] = now
            self.config["db_partial"] = 0.0 if ok is True else now
            self.config["db_incomplete"] = ok == "partial"
            self._save_config()
        if ok == "partial":
            self.log.warning("Базы: часть источников не ответила. Повтор через %d мин",
                             (sources["next"] - sources["last"]) // 60)
        try:
            from analyzer.folderview import reset_bases
            from processmanager.memscan import reset_cache
            reset_cache()
            reset_bases()
            from service.toolscanfiles import reset_bases as reset_privileged_bases
            reset_privileged_bases()
        except Exception:  # noqa: BLE001 — сброс кэша не должен мешать обновлению
            from diag.log import swallowed
            swallowed("служба: сброс кэша баз")
        with self._lock:
            if self._monitor is not None:
                self._monitor.reload_bases()
        self.log.info("Базы обновлены" if ok is True else "Базы обновлены частично")
        self.emit("db", "ok", data={"last_update": now, "partial": ok == "partial",
                                         "issues": issues, "sources": sources})
        return True

    def _report_db_progress(self, value: float) -> None:
        """Ход обновления баз — окнам, не чаще чем на 1%."""
        if self._db_progress is not None and value - self._db_progress < 0.01 and value < 1:
            return
        self._db_progress = value
        self.emit("db_progress", data={"value": round(value, 3)})

    def _log_db_step(self, text: str) -> None:
        """Строка хода обновления (progress) — сразу в журнал службы, а не после update_all:
        иначе во время долгого шага (VirusShare) в журнале тишина и непонятно, где застряло."""
        line = (text or "").strip()
        if line:
            self.log.info("Базы: %s", line[:300])

    def start_pipe(self, name: str | None = None, allowed=None, sddl: str | None = None):
        from service import pipeserver, winapi
        import trustseal
        if allowed is None:
            images = [sys.executable]
            if not getattr(sys, "frozen", False):  # python.exe и pythonw.exe из исходников
                from service.devidentity import images as dev_images
                images = list(dev_images())
            allowed = pipeserver.same_program(*images)
        if sddl is None:
            sddl = pipeserver.PIPE_SDDL if trustseal.is_admin() else \
                pipeserver.pipe_sddl(winapi.current_sid())
        server = pipeserver.PipeServer(name or protocol.pipe_name(), self.handle, allowed, sddl)
        if not server.start():
            raise OSError(server.error)
        self.server = server
        return server

    def stop(self) -> None:
        self.tool_broker.stop()
        # сначала VPN: отключение снимает kill switch и подмену DNS. При выключении Windows
        # время ограничено — пусть его не съедят остановка защиты и ETW
        self.vpn.stop()
        if self.server is not None:
            self.server.stop()
            self.server = None
        if getattr(self, "_db_stop", None) is not None:
            self._db_stop.set()
            self._db_thread.join(timeout=3)
        with self._lock:
            self._stop_monitor()
        self.guards.stop_all()

    def _default_monitor(self, folders, on_event):
        from monitor import RealtimeMonitor
        from quarantine import QUARANTINE_DIR
        import datadirs
        signatures = Path("signatures/hashes.txt")
        return RealtimeMonitor(folders, sig_dir=signatures.parent,
                               rules_dir=Path("signatures/rules"),
                               exclude=[QUARANTINE_DIR, signatures.parent.resolve(), self.folder,
                                        datadirs.ROOT.resolve(), Path(__file__).resolve().parent.parent],
                               on_event=on_event, system=service_system_folders(),
                               system_provider=service_system_folders)

    def _start_monitor(self) -> None:
        self._run += 1
        run = self._run
        self._monitor = self.monitor_factory(
            self.all_folders(), lambda kind, text="", r=run: self._on_monitor(r, kind, text))
        self._status = "Запускаю..."
        self._monitor.start()
        self.log.info("Защита файлов включена (запуск %s), папок пользователей: %s", run,
                      len(self.all_folders()))
        self.guards.apply(True, self.config["guards"])
        self.emit("state", "on", run)

    def _stop_monitor(self) -> None:
        monitor, self._monitor = self._monitor, None
        if monitor is not None:
            self.guards.apply(False, self.config["guards"])
            monitor.stop()
            self._status = "Защита файлов выключена."
            self.log.info("Защита файлов выключена (запуск %s)", self._run)
            self.emit("state", "off", self._run)

    def _on_monitor(self, run: int, kind: str, text: str) -> None:
        """События защиты файлов (поток монитора)."""
        if kind == "threat":
            path, reason, _action = (text.split("\t") + ["", ""])[:3]
            try:
                from recovery import threatlog
                from scanner.engine import reason_level
                threatlog.add(path, reason_level(reason), reason, "Защита файлов")
            except OSError:
                self.log.exception("Журнал защиты: запись не удалась")
            self.log.warning("Находка: %s (%s)", path, reason)
        elif kind == "status":
            self._status = text
        elif kind == "stopped" and run == self._run and self._monitor is not None:
            self._monitor = None  # сам остановился (базы не загрузились)
            self._status = text or "Защита файлов остановлена."
        self.emit(kind, text, run)

    def emit(self, kind: str, text: str = "", run: int = 0, data=None) -> None:
        with self._cond:
            # ход обновления баз — до сотни событий подряд: в буфере остаётся последнее,
            # иначе они вытеснили бы события защиты, которые окно показывает при подключении
            if kind == "db_progress" and self._events and \
                    self._events[-1]["kind"] == "db_progress":
                self._events.pop()
            self._seq += 1
            event = {"seq": self._seq, "kind": kind, "text": text, "run": run,
                     "time": time.strftime("%Y-%m-%d %H:%M:%S")}
            if data is not None:
                event["data"] = data
            # Замена промежуточного прогресса выше не означает потери события.
            if len(self._events) == self._events.maxlen:
                self._evicted_through = self._events[0]["seq"]
            self._events.append(event)
            self._cond.notify_all()

    def emit_data(self, kind: str, data) -> None:
        """События защит, датчиков сети и VPN (сведения — словарём в data)."""
        self.emit(kind, data=data, run=self._run)

    # ---------- окно ----------
    def listening(self, session: int) -> bool:
        """В этом сеансе открыто окно программы: оно недавно опрашивало события."""
        with self._cond:
            seen = self._listeners.get(session)
        return seen is not None and time.monotonic() - seen < LISTEN_FRESH

    def wake_window(self, pid: int) -> int | None:
        """Тревога, которую должен решить пользователь, а окна нет: запустить окно в сеансе
        того, чей процесс остановлен (процесс службы Windows — в сеансе, который на экране).
        Окно запускается от имени пользователя, без прав; тревоги оно получает при запуске
        (guards.state). Возвращает PID окна или None, если запуск не нужен или невозможен."""
        from service import winapi
        session = winapi.session_of(pid) if pid else -1
        if session <= 0:
            session = winapi.active_session()
        if session <= 0:
            self.log.info("Служба: тревога без окна — в систему никто не вошёл")
            return None
        if self.listening(session):
            return None
        now = time.monotonic()
        with self._cond:
            if now - self._woken.get(session, -1e9) < WAKE_PAUSE:
                return None
            self._woken[session] = now
        try:
            started = self.window_launcher(session)
        except OSError as e:
            self.log.warning("Служба: окно в сеансе %s не запущено: %s", session, e)
            return None
        if started:
            self.log.info("Служба: окно программы запущено в сеансе %s (PID %s) — тревога "
                          "ждёт решения", session, started)
        return started

    # ---------- запросы ----------
    def handle(self, client: Client, op: str, args: dict):
        level = protocol.OPS.get(op)
        if level is None:
            raise ValueError(f"неизвестная операция {op}")
        if level == protocol.ADMIN and not client.elevated:
            raise NeedAdmin("нужны права администратора у окна программы")
        if level == protocol.WEAKEN:
            self.check_weaken(client, "protection" if op == "threats.whitelist" else None)
        return getattr(self, "op_" + op.replace(".", "_"))(client, args)

    def check_weaken(self, client: Client, scope=None) -> None:
        if self.config["lock_protection"] and not client.elevated:
            if scope is not None and self.password_auth.valid(client, scope):
                return
            raise Refused("выключение защиты запрещено в настройках службы: нужны права "
                          "администратора")

    def op_hello(self, client, args):
        import ownproc
        ownproc.remember(client.pid)  # Client PID удостоверен pipe, не прислан в JSON.
        import appinfo
        from diag import edition
        # GUI другого пользователя мог войти уже после запуска службы при загрузке.
        # Источник — реестр машины, не присланные пути/имя администратора.
        with self._lock:
            if self._monitor is not None and hasattr(self._monitor, "update_system_folders"):
                self._monitor.update_system_folders(service_system_folders())
        return {"version": appinfo.VERSION, "edition": edition.edition(),
                "protocol": protocol.PROTOCOL, "boot": self.boot, "sid": client.sid,
                "elevated": client.elevated}

    def op_status(self, client, args):
        with self._lock:
            return {"running": self._monitor is not None, "enabled": self.config["enabled"],
                    "run": self._run, "text": self._status,
                    "folders": self.config["folders"].get(client.sid or "?", []),
                    "watched": len(self.all_folders()),
                    "lock_protection": self.config["lock_protection"], "boot": self.boot,
                    "seq": self._seq, "db_last_update": self.config["db_last_update"],
                    "db_partial": self.config["db_incomplete"],
                    "db_issues": self.config["db_issues"],
                    "db_sources": self.config.get("db_sources", {}),
                    "db_progress": self._db_progress}

    def op_events(self, client, args):
        since = int(args.get("since", 0))
        wait = min(MAX_WAIT, max(0.0, float(args.get("wait", 0))))
        with self._cond:  # окно этого сеанса открыто (wake_window); ожидание ниже — ≤ 5 с
            self._listeners[client.session] = time.monotonic() + wait
        if args.get("boot") and args["boot"] != self.boot:
            since = 0  # служба перезапущена: всё нового запуска
        with self._cond:
            if since >= 0 and self._seq <= since and wait:
                self._cond.wait_for(lambda: self._seq > since, timeout=wait)
            events = list(self._events)
            seq = self._seq
            gap = 0 <= since < self._evicted_through
        if since < 0:
            chosen = events[max(since, -EVENTS_PER_CALL):]  # только хвост для журнала
        else:
            chosen = [e for e in events if e["seq"] > since][:EVENTS_PER_CALL]
        cursor = chosen[-1]["seq"] if chosen else seq
        return {"boot": self.boot, "seq": cursor, "events": chosen,
                "gap": gap, "more": cursor < seq}

    def op_protection_set(self, client, args):
        on = bool(args.get("on"))
        sid = client.sid or "?"
        with self._lock:
            if not on:
                if self.config["enabled"] or self._monitor is not None:
                    self.check_weaken(client, "protection")
                self.config["enabled"] = False
                self._save_config()
                self._stop_monitor()
                return self.op_status(client, {})
            if "folders" in args:
                folders = _clean_folders(args.get("folders"))
                old = self.config["folders"].get(sid, [])
                if set(old) - set(folders):
                    self.check_weaken(client)
                before = self.all_folders()
                self.config["folders"][sid] = folders
                changed = set(before) != set(self.all_folders())
            else:
                changed = False
            self.config["enabled"] = True
            self._save_config()
            if self._monitor is not None and changed:
                self._monitor.update_folders(self.all_folders())
            if self._monitor is None:
                self._start_monitor()
            return self.op_status(client, {})

    def op_bases_reload(self, client, args):
        from service.toolscanfiles import reset_bases
        reset_bases()
        with self._lock:
            if self._monitor is not None:
                self._monitor.reload_bases()
        return True

    def op_bases_update(self, client, args):
        """Кнопка «Обновить» в окне: обновить базы сейчас (в фоне, не блокируя канал).
        Ход и итог уходят окнам обычными событиями «db» / «db_progress»."""
        threading.Thread(target=self.update_bases_if_due,
                         kwargs={"force": True, "missing": args.get("missing") is True},
                         daemon=True, name="svc-dbupdate-manual").start()
        return True

    # --- карантин: файлы пользователя — только через переданные дескрипторы ---
    def op_quarantine_list(self, client, args):
        from quarantine import list_quarantine
        return [m for m in list_quarantine(bool(args.get("history")))
                if client.elevated or (client.sid and m.get("sid") == client.sid)]

    def _quarantine_access(self, client, item_id):
        from quarantine import _read_meta
        meta = _read_meta(str(item_id))
        # Старые и машинные записи без владельца изменяет только администратор.
        if not client.elevated and (not client.sid or meta.get("sid") != client.sid):
            raise PermissionError("карантин другой учётной записи")
        return meta

    def _threat_access(self, client, record_id):
        from recovery import threatlog
        record = threatlog.get(str(record_id))
        if record is None:
            raise ValueError("запись журнала не найдена")
        if not client.elevated and (not client.sid or record.get("sid") != client.sid):
            raise PermissionError("изменение общей или чужой записи требует администратора")
        return record

    def op_quarantine_add(self, client, args):
        import msvcrt
        import quarantine
        from service import winapi
        reason = str(args.get("reason") or "")[:500]
        h = winapi.take_handle(client.pid, int(args["handle"]))
        try:
            winapi.check_disk_file(h)
            path = winapi.final_path(h)
            fd = winapi.fd_from_handle(h, write=False)
        except BaseException:
            winapi.close(h)
            raise
        with os.fdopen(fd, "rb") as f:
            f.seek(0)
            qid = quarantine.quarantine_stream(
                f, path, reason,
                delete=lambda: winapi.delete_by_handle(msvcrt.get_osfhandle(f.fileno())),
                sid=client.sid)
        self.log.info("Карантин по запросу окна: %s", path)
        return {"id": qid, "path": path}

    def op_quarantine_restore(self, client, args):
        import quarantine
        from service import winapi
        self._quarantine_access(client, args["id"])
        h = winapi.take_handle(client.pid, int(args["handle"]))
        try:
            winapi.check_disk_file(h)
            dest = winapi.final_path(h)
            fd = winapi.fd_from_handle(h, write=True)
        except BaseException:
            winapi.close(h)
            raise
        with os.fdopen(fd, "wb") as f:
            f.seek(0)
            f.truncate()
            path = quarantine.restore_stream(str(args["id"]), f, dest,
                                             bool(args.get("whitelist", True)))
        self.log.info("Восстановлено из карантина по запросу окна: %s", path)
        return {"path": path}

    def op_quarantine_delete(self, client, args):
        from quarantine import delete_file
        self._quarantine_access(client, args["id"])
        return delete_file(str(args["id"]))

    # --- журнал защиты ---
    def op_threats_list(self, client, args):
        from recovery import threatlog
        # не администратор видит только свои записи и записи защиты всей машины (без sid)
        return threatlog.merged(bool(args.get("include_done")),
                                sid=None if client.elevated else client.sid)

    def op_threats_get(self, client, args):
        from recovery import threatlog
        return threatlog.get(str(args["id"]), sid=None if client.elevated else client.sid)

    def op_threats_add(self, client, args):
        from recovery import threatlog
        level = args.get("level")
        if level not in ("threat", "suspicious"):
            raise ValueError("уровень: threat или suspicious")
        return threatlog.add(str(args.get("path") or "")[:2048], level,
                             str(args.get("text") or "")[:2000],
                             str(args.get("source") or "")[:100],
                             str(args.get("story") or "")[:65536], int(args.get("pid") or 0),
                             sid=client.sid or "")

    def op_threats_whitelist(self, client, args):
        from recovery import threatlog
        sha = str(args.get("sha256") or "").strip().lower()
        if not SHA_RE.fullmatch(sha):
            raise ValueError("нужен SHA-256")
        record_id = str(args["id"])
        record = threatlog.get(record_id, sid=None if client.elevated else client.sid or "")
        if not record:
            raise PermissionError("Запись недоступна для этой учётной записи.")
        own = client.sid and record.get("sid") == client.sid
        shared = client.sid and not record.get("sid") and record.get("scope") == "machine"
        if not (client.elevated or own or shared and self.password_auth.valid(client, "protection")):
            raise PermissionError("Для общей находки включите режим администратора StretchBIT.")
        return threatlog.whitelist_record(record_id, str(args["path"]), sha)

    def op_threats_set_status(self, client, args):
        from recovery import threatlog
        status = str(args["status"])
        if status not in threatlog.STATUS_TEXT:
            raise ValueError("неизвестное состояние")
        self._threat_access(client, args["id"])
        qid = str(args.get("qid") or "")
        if qid:
            self._quarantine_access(client, qid)
        threatlog.set_status(str(args["id"]), status, qid)
        return True

    def op_threats_mark_path(self, client, args):
        from recovery import threatlog
        status = str(args["status"])
        if status not in threatlog.STATUS_TEXT:
            raise ValueError("неизвестное состояние")
        records = [r for r in threatlog.merged(True)
                   if os.path.normcase(r["path"]) == os.path.normcase(str(args["path"]))
                   and r["status"] == threatlog.FOUND]
        for record in records:
            self._threat_access(client, record["id"])
        qid = str(args.get("qid") or "")
        if qid:
            self._quarantine_access(client, qid)
        threatlog.mark_path(str(args["path"]), status, qid)
        return True

    def op_threats_dismiss(self, client, args):
        from recovery import threatlog
        # Проверка владельца и запись под одной блокировкой журнала.
        threatlog.dismiss(str(args["id"]), sid=None if client.elevated else client.sid or "")
        return True

    # --- белый список ---
    def op_whitelist_list(self, client, args):
        from scanner.whitelist import load_whitelist
        return load_whitelist()

    def op_whitelist_add(self, client, args):
        from scanner.whitelist import add_to_whitelist
        sha = str(args.get("sha256") or "").strip().lower()
        if not SHA_RE.match(sha):
            raise ValueError("нужен SHA-256")
        return add_to_whitelist(sha, str(args.get("path") or "")[:2048])

    def op_whitelist_remove(self, client, args):
        from scanner.whitelist import remove_from_whitelist
        return remove_from_whitelist(str(args.get("sha256") or ""))

    # --- настройки службы ---
    def op_config_set(self, client, args):
        with self._lock:
            if "lock_protection" in args:
                self.config["lock_protection"] = bool(args["lock_protection"])
            self._save_config()
            return {"lock_protection": self.config["lock_protection"]}

    # ---------- защиты с правами (service/guards.py) ----------
    def op_guards_state(self, client, args):
        with self._lock:
            return {**self.guards.state(), "wanted": dict(self.config["guards"])}

    def op_guards_refresh(self, client, args):
        """Повторить запуск отсутствующих разрешённых защит после освобождения GUI sources."""
        if args:
            raise ValueError("Параметры повторного запуска защит не принимаются")
        with self._lock:
            self.guards.apply(self._monitor is not None, self.config["guards"])
            return self.op_guards_state(client, {})

    def op_guards_set(self, client, args):
        from service.guards import GUARDS, WITH_FILE_PROTECTION
        with self._lock:
            changes = {k: bool(v) for k, v in args.items() if k in GUARDS}
            if any(not changes.get(k, True) for k in WITH_FILE_PROTECTION):
                raise Refused("Контроль запуска и защита от стилеров работают вместе с защитой файлов.")
            if any(self.config["guards"].get(k) and not v for k, v in changes.items()):
                self.check_weaken(client)
            self.config["guards"].update(changes)
            self._save_config()
            self.guards.apply(self._monitor is not None, self.config["guards"])
            return self.op_guards_state(client, {})

    def op_stealer_decide(self, client, args):
        action = str(args.get("action") or "")
        if action == "allow":
            self.check_weaken(client)
        return self.guards.decide(str(args.get("alarm") or ""), action)

    def op_amsi_register(self, client, args):
        from scanner import amsi
        on = bool(args.get("on"))
        if on:
            if not amsi.dll_sources():
                raise ValueError("нет библиотеки провайдера (native/amsi/bin)")
            amsi.install()
            with self._lock:
                self.config["guards"]["amsi"] = True
                self._save_config()
        else:
            self.check_weaken(client)
            with self._lock:
                self.config["guards"]["amsi"] = False
                self._save_config()
                self.guards.apply(self._monitor is not None, self.config["guards"])
            if amsi.registered():
                amsi.uninstall()
        with self._lock:
            self.guards.apply(self._monitor is not None, self.config["guards"])
        return {"registered": bool(amsi.registered())}

    def op_pslog_policy(self, client, args):
        from scanner import pslog
        on = bool(args.get("on"))
        if not on:
            self.check_weaken(client)
        pslog.set_policy(on)
        with self._lock:  # перезапуск слежения: текст «все / подозрительные»
            self.guards._stop("pslog")
            self.guards.apply(self._monitor is not None, self.config["guards"])
        return {"enabled": pslog.policy_enabled()}

    def op_net_sensors(self, client, args):
        on = bool(args.get("on"))
        if not on:
            self.check_weaken(client, "network")
        self.guards.set_net(on)
        return self.guards.state()

    def op_story_get(self, client, args):
        if client.elevated is not True:
            raise NeedAdmin("История процессов может содержать данные других пользователей")
        if set(args) != {"pid"} or type(args["pid"]) is not int or not 0 < args["pid"] <= 0xFFFFFFFF:
            raise ValueError("Требуется корректный PID")
        from service.guards import story_of
        return story_of(args["pid"])

    # ---------- брандмауэр ----------
    def op_firewall_block_ip(self, client, args):
        from networkmonitor import firewall
        return firewall.block_ip(str(args.get("ip") or ""))

    def op_firewall_block_program(self, client, args):
        from networkmonitor import firewall
        exe = str(args.get("exe") or "")
        if not os.path.isabs(exe) or len(exe) > 1024 or any(c in exe for c in "\0\r\n"):
            raise ValueError("путь программы — полный")
        return firewall.block_program(exe)

    def op_firewall_unblock(self, client, args):
        from networkmonitor import firewall
        names = args.get("names")
        if not isinstance(names, list) or not names or len(names) > 64 or not all(
                isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}", n) and
                n.lower().startswith(firewall.OWN_PREFIXES) for n in names):
            raise ValueError("снимаются только правила программы (sbit-...)")
        firewall.unblock(names, str(args.get("target") or "")[:1024])
        return True

    # ---------- журнал действий службы ----------
    def op_journal_list(self, client, args):
        from recovery import journal
        rows = []
        public = {"tool_owner", "tool_admin_undo", "entry_key", "source", "service", "id", "sha256"}
        for row in journal.read_all():
            if row.get("op", "").startswith("tool.") and not client.elevated:
                if row.get("data", {}).get("tool_owner") != client.sid:
                    continue
                row = {**row, "data": {key: value for key, value in row["data"].items() if key in public}}
                row.pop("mac", None)  # Проверяется только полный оригинал у backend, не публичная проекция.
            elif not client.elevated:
                row = {**row, "title": "Старое системное действие: " + str(row.get("op", "")),
                       "data": {key: value for key, value in row.get("data", {}).items() if key == "entry_key"}}
                row.pop("mac", None)
            rows.append(row)
        return rows

    def op_journal_undo(self, client, args):
        from recovery import journal
        row = next((row for row in journal.read_all() if row["id"] == str(args.get("id") or "")), None)
        if row is not None and row.get("op", "").startswith("tool."):
            if row["data"].get("tool_owner") != client.sid and not client.elevated:
                raise PermissionError("Действие инструмента принадлежит другому пользователю")
            if row["data"].get("tool_admin_undo") and not client.elevated:
                raise NeedAdmin("Этот откат может ослабить системную защиту: нужен администратор")
        elif row is not None:
            if client.elevated is not True:
                raise NeedAdmin("Старые действия отменяются через подтверждённый legacy-пакет")
            from service.toollegacy import prepare, execute
            if journal.check(row) != "ok":
                raise PermissionError("Нужна подлинная подписанная серверная запись")
            prepare(row)
            message = execute(row)
            self._legacy_changed(row["op"])
            journal.mark_undone([row["id"]], {row["id"]: row})
            return message
        return journal.undo(str(args.get("id") or ""))

    def op_journal_cleanup(self, client, args):
        from recovery import journal
        return journal.cleanup()

    # ---------- VPN (service/vpnhost.py) ----------
    def op_vpn_connect(self, client, args):
        profile = args.get("profile")
        if not isinstance(profile, dict):
            raise ValueError("нужен профиль")
        return self.vpn.connect(profile, args.get("settings") or {}, args.get("options"))

    def op_vpn_disconnect(self, client, args):
        return self.vpn.disconnect()

    def op_vpn_status(self, client, args):
        return self.vpn.status()

    def op_vpn_counters(self, client, args):
        return list(self.vpn.counters())

    def op_vpn_release_block(self, client, args):
        return self.vpn.release_block()

    def op_launcher_status(self, client, args):
        from service.toolbroker import ACTIONS
        return {"allowed": self.config["launcher_allowed"], "broker": 1, "operations": sorted(ACTIONS)}

    def op_launcher_policy(self, client, args):
        if set(args) != {"allowed"} or type(args.get("allowed")) is not bool:
            raise ValueError("Разрешение launcher должно быть логическим")
        with self._lock:
            self.config["launcher_allowed"] = args["allowed"]
            self._save_config()
        return self.op_launcher_status(client, {})

    def op_launcher_open(self, client, args):
        raise PermissionError("Запуск окон SYSTEM удалён; используйте ограниченный брокер операций")

    def op_tool_start(self, client, args):
        with self._lock:
            from service.passwordauth import TOOL_ACTIONS
            if args.get("action") in TOOL_ACTIONS and self.password_auth.valid(client, "tools"):
                from types import SimpleNamespace
                client = SimpleNamespace(sid=client.sid, session=client.session, pid=client.pid,
                                         elevated=True)
            elif args.get("action") == "trust.accept" and self.password_auth.valid(client, "settings"):
                from types import SimpleNamespace
                client = SimpleNamespace(sid=client.sid, session=client.session, pid=client.pid,
                                         elevated=True)
            return self.tool_broker.start(client, args, self.config["launcher_allowed"])

    def op_access_status(self, client, args):
        if args:
            raise ValueError("Статус не принимает параметры")
        return self.password_auth.status()

    def op_access_valid(self, client, args):
        if set(args) != {"scope"}:
            raise ValueError("Требуется область разрешения")
        return self.password_auth.valid(client, args["scope"])

    def op_access_remaining(self, client, args):
        if args:
            raise ValueError("Проверка срока доступа не принимает параметры")
        return self.password_auth.remaining_ms(client)

    def op_access_revoke(self, client, args):
        if args:
            raise ValueError("Завершение доступа не принимает параметры")
        return self.password_auth.revoke(client)

    def op_access_unlock(self, client, args):
        if set(args) != {"password", "scope", "seconds"}:
            raise ValueError("Требуются пароль, функция и срок доступа")
        return self.password_auth.unlock(client, args["password"], args["scope"], args["seconds"])

    def op_access_verify(self, client, args):
        if set(args) != {"password"}:
            raise ValueError("Требуется текущий пароль")
        return self.password_auth.verify(client, args["password"])

    def op_access_change(self, client, args):
        if set(args) != {"current", "new"}:
            raise ValueError("Требуются текущий и новый пароль")
        return self.password_auth.change(client, args["current"], args["new"])

    def op_access_create(self, client, args):
        if set(args) != {"new"}:
            raise ValueError("Требуется новый пароль")
        return self.password_auth.create(client, args["new"])

    def op_access_propose_exit(self, client, args):
        if args:
            raise ValueError("Заявка на выход не принимает параметры")
        return self.password_auth.propose_exit(client)

    def op_access_propose_reset(self, client, args):
        if args:
            raise ValueError("Заявка на сброс пароля не принимает параметры")
        return self.password_auth.propose_reset(client)

    def op_access_abandon(self, client, args):
        return self.password_auth.abandon(client, self._ticket(args))

    def op_access_propose(self, client, args):
        if set(args) != {"scope", "seconds"}:
            raise ValueError("Требуются функция и срок доступа")
        return self.password_auth.propose_scope(client, args["scope"], args["seconds"])

    def op_access_approval_info(self, client, args):
        return self.password_auth.approval(client, self._ticket(args))

    def op_access_approve(self, client, args):
        return self.password_auth.approval(client, self._ticket(args), approve=True)

    def op_access_result(self, client, args):
        return self.password_auth.result(client, self._ticket(args))

    def op_tool_poll(self, client, args):
        return self.tool_broker.poll(client, args, self.config["launcher_allowed"])

    def op_tool_cancel(self, client, args):
        return self.tool_broker.cancel(client, args, self.config["launcher_allowed"])

    def op_tool_release(self, client, args):
        return self.tool_broker.release(client, args)

    @staticmethod
    def _ticket(args):
        if set(args) != {"ticket"} or not isinstance(args["ticket"], str):
            raise ValueError("Требуется только идентификатор заявки")
        return args["ticket"]

    def op_tool_propose(self, client, args):
        return self.tool_broker.approvals.propose(client, args, self.config["launcher_allowed"])

    def op_tool_approval_info(self, client, args):
        return self.tool_broker.approvals.info(client, self._ticket(args))

    def op_tool_approve(self, client, args):
        with self._lock:
            return self.tool_broker.approvals.approve(client, self._ticket(args), self.config["launcher_allowed"])

    def op_tool_approval_reject(self, client, args):
        return self.tool_broker.approvals.reject(client, self._ticket(args))

    def op_tool_approval_result(self, client, args):
        return self.tool_broker.approvals.result(client, self._ticket(args))

    def op_tool_approval_abandon(self, client, args):
        return self.tool_broker.approvals.abandon(client, self._ticket(args))


def _launch_window(session: int) -> int | None:
    """Окно программы в сеансе пользователя. Только собранная программа: из исходников
    (python -m service --console) служба — обычный процесс разработчика, окно он откроет сам."""
    if not getattr(sys, "frozen", False):
        return None
    from service import winapi
    return winapi.launch_in_session(session, sys.executable, "--alarm")  # без окна UAC


class _NullGuard:
    """Защита-заглушка ядра с подставным монитором (тесты): ничего не запускает."""

    def __init__(self, *callbacks, **_kw):
        self.callbacks = callbacks
        self.error = ""

    def start(self):
        return ""  # ScriptBlockWatch.start: пусто — запущено; AmsiServer.start → проверка ниже

    def stop(self):
        pass

    def reload_trust(self):
        pass
