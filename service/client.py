"""Клиент канала службы (интерфейс без прав администратора).

Канал открывается с SECURITY_IDENTIFICATION: сервер может узнать, кто подключился, но не
действовать от имени пользователя. До первого запроса сервер сверяется: его PID — PID
службы из диспетчера служб (собранная программа) или этот же интерпретатор (разработка,
python -m service --console). Иначе имя канала занял кто-то другой — ServiceUnavailable.
"""
import itertools
import os
import sys
import threading
import time

from service import protocol, winapi

CALL_TIMEOUT = 15.0       # запрос и ответ (проверка файла при карантине — дольше обычного)
CONNECT_TIMEOUT = 1.0


class ServiceError(OSError):
    """Служба ответила ошибкой, которая не мапится на стандартное исключение."""


class ServiceUnavailable(ServiceError):
    """Службы нет, канал занят чужим процессом или связь оборвалась."""

    def __init__(self, message="", reason="timeout"):
        super().__init__(message)
        self.reason = reason


class Refused(PermissionError):
    """Служба отказала: операция ослабляет защиту, а она запрещена (lock_protection)."""


class NeedAdminRemote(PermissionError):
    """Нужны права администратора у клиента (config.set)."""


class ToolBusyRemote(ServiceError):
    """Брокер занят; задание ещё не создано."""


ERRORS = {"FileExistsError": FileExistsError, "FileNotFoundError": FileNotFoundError,
          "ValueError": ValueError, "PermissionError": PermissionError,
          "NeedAdmin": NeedAdminRemote, "Refused": Refused, "ToolBusy": ToolBusyRemote}


def service_server_check():
    """Сервер канала — запущенная служба (PID из диспетчера служб)."""
    from service import scm

    def check(pid: int) -> bool:
        info = scm.query(protocol.service_name())
        return bool(info) and info["pid"] == pid and info["state"] == scm.RUNNING
    return check


def dev_server_check():
    """Разработка: сервер — этот же интерпретатор (ядро в консоли или в этом процессе)."""
    from service.devidentity import images
    expected = images()

    def check(pid: int) -> bool:
        if pid == os.getpid():
            return True
        image = winapi.process_image(pid)
        return bool(image) and os.path.normcase(os.path.abspath(image)) in expected
    return check


class ServiceClient:
    """Одно подключение к каналу; запросы по очереди (lock). Обрыв — переподключение при
    следующем запросе."""

    def __init__(self, name: str | None = None, verify_server=None,
                 timeout: float = CALL_TIMEOUT):
        self.name = name or protocol.pipe_name()
        self.verify_server = verify_server or (
            dev_server_check() if protocol.dev_mode() else service_server_check())
        self.timeout = timeout
        self._h = None
        self._lock = threading.Lock()
        self._ids = itertools.count(1)

    def _open(self) -> None:
        k = winapi.k32()
        deadline = time.monotonic() + CONNECT_TIMEOUT
        while True:
            h = k.CreateFileW(self.name, winapi.CLIENT_ACCESS, 0, None, winapi.OPEN_EXISTING,
                              winapi.FILE_FLAG_OVERLAPPED | winapi.SECURITY_SQOS_PRESENT |
                              winapi.SECURITY_IDENTIFICATION, None)
            if h and h != winapi.INVALID_HANDLE:
                break
            err = winapi.last_error()
            if err != winapi.ERROR_PIPE_BUSY or time.monotonic() >= deadline:
                raise ServiceUnavailable(f"нет связи со службой ({err})",
                                         {2: "missing", 5: "access", 231: "busy"}.get(err, "unknown"))
            k.WaitNamedPipeW(self.name, 200)
        import ctypes
        from ctypes import wintypes
        mode = wintypes.DWORD(winapi.PIPE_READMODE_MESSAGE)
        k.SetNamedPipeHandleState(h, ctypes.byref(mode), None, None)
        pid = winapi.server_pid(h)
        if not pid or not self.verify_server(pid):
            winapi.close(h)
            raise ServiceUnavailable(f"канал {self.name} создан не службой (PID {pid})", "identity")
        if self.name.startswith(r"\\.\pipe\sbit-archive-") and winapi.handle_owner_sid(h) != "S-1-5-18":
            winapi.close(h)
            raise ServiceUnavailable("Архивный launcher не принадлежит SYSTEM", "identity")
        import ownproc
        ownproc.remember(pid)  # Только после проверки сервера; его память содержит наши YARA-базы.
        self._h = h

    def close(self) -> None:
        with self._lock:
            winapi.close(self._h)
            self._h = None

    def call(self, op: str, timeout: float | None = None, **args):
        with self._lock:
            for attempt in (1, 2):
                if self._h is None:
                    self._open()
                rid = next(self._ids)
                data = protocol.request(rid, op, args)
                wait = timeout or self.timeout
                sent = winapi.write_message(self._h, data, wait)
                reply = winapi.read_message(self._h, protocol.MAX_REPLY, wait,
                                            first_timeout=wait) if sent else None
                if reply is not None:
                    break
                winapi.close(self._h)
                self._h = None
                # заново — только если запрос не ушёл (служба перезапущена, канал старый):
                # ушедший запрос мог выполниться (карантин), повтор сделал бы его дважды
                if sent or attempt == 2:
                    raise ServiceUnavailable(f"служба не ответила на {op}")
        msg = protocol.decode(reply)
        if msg.get("ok"):
            return msg.get("result")
        cls = ERRORS.get(msg.get("type"), ServiceError)
        raise cls(msg.get("error") or "ошибка службы")


class RemoteMonitor:
    """Защита файлов в службе — для окна вместо monitor.RealtimeMonitor (self.monitor):
    start/stop/reload_bases идут запросами. run — номер запуска защиты в службе: события
    прежних запусков окно не путает с текущим."""
    remote = True

    def __init__(self, client: ServiceClient, folders=None, run: int = 0):
        self.client = client
        self.folders = None if folders is None else [str(f) for f in folders]
        self.run = run

    def start(self) -> dict:
        args = {"on": True}
        if self.folders is not None:
            args["folders"] = self.folders
        status = self.client.call("protection.set", **args)
        self.run = status["run"]
        return status

    def stop(self) -> None:
        """Refused — выключение запрещено в настройках службы."""
        self.client.call("protection.set", on=False, timeout=45.0)

    def update_folders(self, folders) -> None:
        proposed = [str(f) for f in folders]
        status = self.client.call("protection.set", on=True, folders=proposed)
        self.folders = proposed
        self.run = status["run"]

    def reload_bases(self) -> None:
        try:
            self.client.call("bases.reload")
        except ServiceError:
            from diag.log import swallowed
            swallowed("служба: перечитать базы")


class EventPump:
    """Поток длинного опроса событий: on_event(событие) для каждого нового и
    on_link(True/False) при появлении и потере связи. Своё подключение."""

    def __init__(self, client: ServiceClient, on_event, on_link=None, replay: int = 100):
        self.client = client
        self.on_event = on_event
        self.on_link = on_link or (lambda up: None)
        self.replay = replay
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.boot = ""
        self.seq = -1

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="svc-events", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.client.close()

    def _run(self) -> None:
        up = None
        resync = False
        while not self._stop.is_set():
            try:
                since = self.seq if self.seq >= 0 else -self.replay
                got = self.client.call("events", timeout=8.0, since=since, wait=2.0,
                                       boot=self.boot)
            except ServiceError:
                if up is not False:
                    up = False
                    self.on_link(False)
                self._stop.wait(2.0)
                continue
            replay = self.seq < 0  # первые события — прежние, для журнала на странице
            if up is not True or got["boot"] != self.boot or got.get("gap"):
                resync = True
            up = True
            self.boot = got["boot"]
            self.seq = got["seq"]
            for event in got["events"]:
                event["replay"] = replay
                try:
                    self.on_event(event)
                except Exception:  # noqa: BLE001 — ошибка обработчика не останавливает опрос
                    from diag.log import swallowed
                    swallowed("служба: обработчик события")
            # После рестарта или переполнения сначала доставляем накопившиеся события,
            # затем сверяем текущее состояние, чтобы старый прогресс не затёр итог.
            if resync and not got.get("more"):
                resync = False
                self.on_link(True)


def _ready_client(client, wait=10.0):
    """SCM RUNNING ещё не означает готовый pipe. Повторы ограничены общим сроком."""
    deadline = time.monotonic() + wait
    while True:
        try:
            hello = client.call("hello", timeout=min(3.0, max(0.05, deadline - time.monotonic())),
                        protocol=protocol.PROTOCOL)
            from diag import core_status
            core_status.connected(hello)
            return client
        except ServiceError as error:
            client.close()
            if time.monotonic() >= deadline:
                from diag import core_status
                core_status.failed(getattr(error, "reason", "unknown"))
                return None
            time.sleep(min(0.2, max(0, deadline - time.monotonic())))


def connect(verify_server=None) -> ServiceClient | None:
    """Служба установлена, запущена и отвечает — клиент; иначе None (работа без службы)."""
    if not winapi.available():
        return None
    if getattr(sys, "frozen", False):
        import deployment
        if not deployment.installed_with_service():
            if not deployment.ready(pending=sys.argv[1:] == ["--archive-probe"]):
                from diag import core_status
                core_status.failed("identity")
                return None
            import archive_runtime
            client = ServiceClient(deployment.pipe_name(), verify_server or archive_runtime.server_check)
            return _ready_client(client)
    if not protocol.dev_mode():
        if not getattr(sys, "frozen", False):
            return None  # из исходников — только с ядром в консоли (STRETCHBIT_SERVICE_DEV=1)
        from service import scm
        info = scm.query(protocol.service_name())
        if not info or info["state"] not in (scm.RUNNING, scm.START_PENDING):
            from diag import core_status
            core_status.failed("stopped" if info and not info.get("pid") else "unknown")
            return None
        if info["state"] == scm.START_PENDING:
            try:
                scm.wait_running(protocol.service_name(), wait=15.0)
            except OSError as error:
                from diag.log import get
                from diag import core_status
                core_status.failed("timeout")
                get("service").warning("Ядро защиты не запустилось: %s", error)
                return None
    client = ServiceClient(verify_server=verify_server)
    return _ready_client(client)
