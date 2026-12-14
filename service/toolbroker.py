"""Узкий брокер инструментов: ни GUI SYSTEM, ни команд/путей от пользователя.

Новая привилегированная операция добавляется сюда явно. Неизвестные возможности
не заменяются запуском целого окна с системным токеном.
"""
import secrets
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from service.toolops import OPERATIONS, REFERENCED, Operations

INTEGRITY = {
    "sfc_verify": ("sfc.exe", "/verifyonly"),
    "sfc_scan": ("sfc.exe", "/scannow"),
    "dism_check": ("dism.exe", "/Online", "/Cleanup-Image", "/CheckHealth"),
    "dism_scan": ("dism.exe", "/Online", "/Cleanup-Image", "/ScanHealth"),
    "dism_restore": ("dism.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"),
}
ACTIONS = frozenset({"restore.list", "restore.create", "restore.enable",
                     *("integrity." + key for key in INTEGRITY), *OPERATIONS})
MAX_OUTPUT = 256 * 1024
MAX_RESULT = 8 * 1024 * 1024
MAX_JOBS = 16
RETAIN_SECONDS = 600


class ToolBusy(OSError):
    """Отказ до создания задания: безопасно немного подождать и повторить start."""


@dataclass
class Job:
    owner: tuple
    action: str
    output: str = ""
    result: object = None
    error: str = ""
    done: bool = False
    code: int | None = None
    process: object = None
    cancelled: bool = False
    finished: float = 0
    lock: object = field(default_factory=threading.Lock)
    request: dict = field(default_factory=dict)
    admin: bool = False
    error_kind: str = ""


def owner(client) -> tuple:
    """Идентичность берётся из pipe, а не из полей запроса."""
    import re
    if client.pid <= 0 or client.session <= 0 or not isinstance(client.sid, str) or \
            not re.fullmatch(r"S-\d+(?:-\d+){2,}", client.sid, re.ASCII):
        raise PermissionError("Нет подтверждённого пользователя инструмента")
    return client.sid, client.session, client.pid


def validate(args: dict) -> tuple[str, str]:
    if not isinstance(args, dict):
        raise ValueError("Брокер не принимает команды, пути, PID или параметры запуска")
    action = args.get("action")
    if not isinstance(action, str) or action not in ACTIONS:
        raise ValueError("Неизвестная операция инструмента")
    keys = {"action", "ref"} if action in REFERENCED else {"action", "description"}
    if action in ("files.inspect", "scope.directory", "trust.inspect"):
        keys = {"action", "handle"}
        if type(args.get("handle")) is not int or not 0 < args["handle"] < 2 ** 64:
            raise ValueError("Требуется дескриптор файла исходного клиента")
    if action == "files.walk_plan":
        keys = {"action", "targets"}
        targets = args.get("targets")
        import re
        from service.scopedfs import name_ok
        if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
            raise ValueError("Нужен набор не более 64 каталогов")
        for target in targets:
            if not isinstance(target, dict) or set(target) != {"ref", "parts", "recursive", "limit"} or \
                    not isinstance(target["ref"], str) or not re.fullmatch(r"[0-9a-f]{64}", target["ref"]) or \
                    not isinstance(target["parts"], list) or len(target["parts"]) > 64 or \
                    type(target["recursive"]) is not bool or target["limit"] not in (None, 16 * 1024 * 1024):
                raise ValueError("Неверная область обхода")
            for part in target["parts"]:
                name_ok(part)
    if action == "usb.request_plan":
        keys = {"action", "ref", "targets"}
        from service.scopedfs import name_ok
        targets = args.get("targets")
        if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
            raise ValueError("Нужно не более 64 выбранных объектов USB")
        for target in targets:
            if not isinstance(target, dict) or set(target) != {"parts", "action", "directory"} or \
                    target["action"] not in ("quarantine", "restore_folder", "unhide") or \
                    type(target["directory"]) is not bool or not isinstance(target["parts"], list) or \
                    not 1 <= len(target["parts"]) <= 4:
                raise ValueError("Неверный выбор объектов USB")
            for part in target["parts"]:
                name_ok(part)
        if len({tuple(x.casefold() for x in t["parts"]) for t in targets}) != len(targets):
            raise ValueError("Повторяющиеся объекты ремонта USB")
    if action == "vss.plan":
        keys = {"action", "targets"}
        targets = args.get("targets")
        import re
        if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
            raise ValueError("Нужно не более 64 выбранных документов VSS")
        for target in targets:
            if not isinstance(target, dict) or set(target) not in ({"ref", "handle"}, {"ref", "name"}) or \
                    not isinstance(target["ref"], str) or not re.fullmatch(r"[0-9a-f]{64}", target["ref"]):
                raise ValueError("Нужен дескриптор собственного документа и закреплённая папка")
            if "handle" in target and (type(target["handle"]) is not int or not 0 < target["handle"] < 2 ** 64):
                raise ValueError("Неверный дескриптор документа")
            if "name" in target:
                from service.scopedfs import name_ok
                name_ok(target["name"])
    if action == "usb.repair_plan":
        keys = {"action", "refs"}
        import re
        refs = args.get("refs")
        if not isinstance(refs, list) or not 1 <= len(refs) <= 64 or any(
                not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{64}", ref) for ref in refs):
            raise ValueError("Нужен ограниченный набор ссылок USB")
        if len(set(refs)) != len(refs):
            raise ValueError("Повторяющиеся объекты USB")
    if action in ("journal.plan", "journal.legacy_plan", "journal.verify_local"):
        keys = {"action", "ids"}
        if action in ("journal.legacy_plan", "journal.verify_local") and "handle" in args:
            keys.add("handle")
            if type(args["handle"]) is not int or not 0 < args["handle"] < 2 ** 64:
                raise ValueError("Требуется READ-дескриптор исходного журнала")
        if action == "journal.verify_local" and "handle" not in args:
            raise ValueError("Нужен READ-дескриптор исходного локального журнала")
        ids = args.get("ids")
        import re
        if not isinstance(ids, list) or not 1 <= len(ids) <= 128 or any(
                not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{32}", key, re.ASCII) for key in ids):
            raise ValueError("Требуются идентификаторы не более 128 действий")
        if len(set(ids)) != len(ids):
            raise ValueError("Повторяющиеся действия в откате")
    if action == "process.plan":
        keys = {"action", "refs"}
        refs = args.get("refs")
        import re
        if not isinstance(refs, list) or not 1 <= len(refs) <= 2048 or any(
                not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{64}", ref, re.ASCII) for ref in refs):
            raise ValueError("Требуется ограниченный список ссылок из описи процессов")
        if len(set(refs)) != len(refs):
            raise ValueError("Повторяющиеся процессы в задании")
    if action in ("process.scan", "process.scan_batch"):
        keys |= {"full", "community"}
        if any(type(args[key]) is not bool for key in ("full", "community") if key in args):
            raise ValueError("Параметры сканирования памяти должны быть логическими")
    if set(args) - keys:
        raise ValueError("Недопустимые параметры инструмента")
    if action in REFERENCED:
        import re
        if not isinstance(args.get("ref"), str) or not re.fullmatch(r"[0-9a-f]{64}", args["ref"], re.ASCII):
            raise ValueError("Требуется ссылка из результатов диагностики")
    description = args.get("description", "")
    if not isinstance(description, str) or len(description) > 150 or \
            any(ord(char) < 32 for char in description):
        raise ValueError("Неверное описание точки восстановления")
    if "description" in args and action != "restore.create":
        raise ValueError("У этой операции нет описания")
    return action, description


class ToolBroker:
    def __init__(self, runner=None):
        self.runner = runner or self._run
        self.jobs: dict[str, Job] = {}
        self.lock = threading.Lock()
        self.stopping = False
        self.operations = Operations()
        from service.toolapproval import Approvals
        self.approvals = Approvals(self)

    @staticmethod
    def allowed(permitted: bool) -> None:
        if not permitted:
            raise PermissionError("Администратор отключил системные операции инструментов")

    def start(self, client, args: dict, permitted: bool) -> dict:
        self.allowed(permitted)
        identity = owner(client)
        action, description = validate(args)
        with self.lock:
            if self.stopping:
                raise OSError("Брокер останавливается")
            now = time.monotonic()
            self.jobs = {key: job for key, job in self.jobs.items()
                         if not job.done or now - job.finished < RETAIN_SECONDS}
            if any(not job.done for job in self.jobs.values()):
                raise ToolBusy("Системная операция уже выполняется; дождитесь её окончания")
            if len(self.jobs) >= MAX_JOBS:
                raise OSError("Достигнут лимит недавних системных операций; повторите позже")
            key = secrets.token_hex(32)
            job = Job(identity, action, request=dict(args), admin=client.elevated is True)
            self.jobs[key] = job
            threading.Thread(target=self._execute, args=(job, description),
                             daemon=True, name="tool-broker").start()
        return {"job": key}

    def _execute(self, job: Job, description: str) -> None:
        try:
            result = self.operations.run(job) if job.action in OPERATIONS else self.runner(job, description)
            if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESULT:
                raise OSError("Результат инструмента слишком большой для безопасного ответа")
            job.result = result
        except Exception as error:  # noqa: BLE001 — ошибка фоновой операции идёт в её результат
            job.error = str(error)[:4096]
            job.error_kind = type(error).__name__
        finally:
            with job.lock:
                job.process = None
                job.finished = time.monotonic()
                job.done = True

    def _job(self, client, args: dict) -> Job:
        import re
        if not isinstance(args, dict) or set(args) != {"job"} or not isinstance(args["job"], str) or \
                not re.fullmatch(r"[0-9a-f]{64}", args["job"], re.ASCII):
            raise ValueError("Требуется идентификатор операции")
        with self.lock:
            job = self.jobs.get(args["job"])
            if job is not None and job.done and time.monotonic() - job.finished >= RETAIN_SECONDS:
                del self.jobs[args["job"]]
                job = None
        if job is None or job.owner != owner(client):
            raise PermissionError("Операция принадлежит другому процессу/пользователю")
        return job

    def poll(self, client, args: dict, permitted: bool) -> dict:
        job = self._job(client, args)
        with job.lock:
            return {"done": job.done, "output": job.output, "result": job.result if job.done else None,
                    "error": job.error if job.done else "", "error_kind": job.error_kind, "code": job.code}

    def cancel(self, client, args: dict, permitted: bool) -> bool:
        # Административное отключение запрещает новые операции, не отмену уже начатой.
        job = self._job(client, args)
        with job.lock:
            # Не произвольный PID: только сохранённый Popen фиксированной SFC/DISM.
            if job.action.startswith("integrity.") and not job.done:
                job.cancelled = True
                if job.process is not None and job.process.poll() is None:
                    job.process.terminate()
            elif job.action in ("process.scan_batch", "process.memory_batch", "files.walk",
                                "usb.scan", "vss.restore") and not job.done:
                job.cancelled = True  # Между процессами; чужие процессы не завершаются.
        return True

    def release(self, client, args: dict) -> bool:
        job = self._job(client, args)
        with self.lock:
            if not job.done:
                raise ValueError("Нельзя освободить выполняющуюся операцию")
            self.jobs.pop(args["job"], None)
        return True

    def stop(self) -> None:
        with self.lock:
            self.stopping = True
        self.operations.scopes.close()
        # Начатое восстановление Windows не обрывать принудительно при остановке backend.

    @staticmethod
    def _run(job: Job, description: str):
        from recovery import system
        if job.action == "restore.list":
            return [asdict(point) for point in system.list_restore_points()[:1000]]
        if job.action == "restore.create":
            return system.create_restore_point(description or "StretchBIT")
        if job.action == "restore.enable":
            return system.enable_system_protection()
        import syscmd
        command = INTEGRITY[job.action.removeprefix("integrity.")]
        args = [syscmd.system_exe(command[0]), *command[1:]]

        def output(text):
            with job.lock:
                job.output = (job.output + text)[-MAX_OUTPUT:]

        def started(process):
            with job.lock:
                job.process = process
                if job.cancelled and process.poll() is None:
                    process.terminate()

        # Исполняемый файл и все аргументы определены кодом backend, не GUI.
        code = system.run_command(args, output, started)
        with job.lock:
            job.code = code
        return code
