"""Непривилегированный C++23 replay-worker. Не запускает Rizin и не связан со службой."""
from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes as wt
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import struct
import subprocess
import threading
import time

PROTOCOL = 1
SCHEMA = "native-observation-v1"
MAX_FRAME = 16 * 1024 * 1024
MAX_RESULT = 128 * 1024 * 1024
DEFAULT_WORKER = Path(__file__).resolve().parent.parent / "build/analysis-worker/analysis-worker.exe"


class NativeWorkerError(RuntimeError):
    def __init__(self, message: str, *, category: str = "worker-error"):
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class WorkerLimits:
    startup_timeout: float = 20
    operation_timeout: float = 30
    memory_bytes: int = 1024 * 1024 * 1024
    cpu_seconds: int = 120
    stderr_bytes: int = 4 * 1024 * 1024

    def validate(self):
        for value in (self.startup_timeout, self.operation_timeout):
            if isinstance(value, bool) or not math.isfinite(value) or not 0 < value <= 120:
                raise ValueError("Недопустимый таймаут worker")
        if (type(self.memory_bytes) is not int or not 32 * 1024**2 <= self.memory_bytes <= 1024**3
                or type(self.cpu_seconds) is not int or not 1 <= self.cpu_seconds <= 120
                or type(self.stderr_bytes) is not int or not 1024 <= self.stderr_bytes <= 4 * 1024**2):
            raise ValueError("Недопустимые лимиты worker")


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                 "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimits), ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


def _windows():
    if os.name != "nt":
        raise OSError("Первая версия replay-worker поддерживает только Windows")
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
    k.CreateJobObjectW.restype = wt.HANDLE
    k.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k.SetInformationJobObject.restype = wt.BOOL
    k.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p]
    k.QueryInformationJobObject.restype = wt.BOOL
    k.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    k.AssignProcessToJobObject.restype = wt.BOOL
    k.ResumeThread.argtypes = [wt.HANDLE]
    k.ResumeThread.restype = wt.DWORD
    k.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k.TerminateProcess.restype = wt.BOOL
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    return k


def _ordinary_token():
    """Запретить повышенный/SYSTEM родитель до создания процесса; worker проверяет себя повторно."""
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k = _windows()
    k.GetCurrentProcess.restype = wt.HANDLE
    adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    adv.OpenProcessToken.restype = wt.BOOL
    adv.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                      wt.DWORD, ctypes.POINTER(wt.DWORD)]
    adv.GetTokenInformation.restype = wt.BOOL
    adv.IsWellKnownSid.argtypes = [ctypes.c_void_p, ctypes.c_int]
    adv.IsWellKnownSid.restype = wt.BOOL
    token = wt.HANDLE()
    if not adv.OpenProcessToken(k.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        elevation, size = wt.DWORD(), wt.DWORD()
        if not adv.GetTokenInformation(token, 20, ctypes.byref(elevation), ctypes.sizeof(elevation),
                                       ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        user = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, user, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = ctypes.cast(user, ctypes.POINTER(ctypes.c_void_p))[0]
        if elevation.value or adv.IsWellKnownSid(sid, 22):  # WinLocalSystemSid
            raise NativeWorkerError("Worker запрещён из elevated/SYSTEM контекста", category="security-error")
    finally:
        k.CloseHandle(token)


class _Process:
    """Create suspended, назначить закрытый Job, затем resume. Никакого fallback без Job."""
    def __init__(self, executable: Path, limits: WorkerLimits):
        import _winapi
        import msvcrt

        _ordinary_token()
        self.k = _windows()
        self.job = self.k.CreateJobObjectW(None, None)
        self.handle = None
        self.pid = None
        self.stdin = self.stdout = self.stderr = None
        self._kill_lock = threading.Lock()
        if not self.job:
            raise ctypes.WinError(ctypes.get_last_error())
        handles = []
        thread = None
        try:
            info = _ExtendedLimits()
            info.BasicLimitInformation.LimitFlags = 0x2000 | 0x8 | 0x100 | 0x200 | 0x2
            info.BasicLimitInformation.ActiveProcessLimit = 1
            info.BasicLimitInformation.PerProcessUserTimeLimit = limits.cpu_seconds * 10_000_000
            info.ProcessMemoryLimit = info.JobMemoryLimit = limits.memory_bytes
            if not self.k.SetInformationJobObject(self.job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            in_read, in_write = _winapi.CreatePipe(None, 0)
            handles.extend([in_read, in_write])
            out_read, out_write = _winapi.CreatePipe(None, 0)
            handles.extend([out_read, out_write])
            err_read, err_write = _winapi.CreatePipe(None, 0)
            handles.extend([err_read, err_write])
            inherited = [in_read, out_write, err_write]
            for h in inherited:
                os.set_handle_inheritable(h, True)
            si = subprocess.STARTUPINFO()
            si.dwFlags = subprocess.STARTF_USESTDHANDLES
            si.hStdInput, si.hStdOutput, si.hStdError = inherited
            si.lpAttributeList = {"handle_list": inherited}
            env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "TEMP", "TMP")
                   if name in os.environ}
            flags = 0x00000004 | subprocess.CREATE_NO_WINDOW | 0x00080000  # SUSPENDED | EXTENDED_STARTUPINFO
            self.handle, thread, self.pid, _ = _winapi.CreateProcess(
                str(executable), subprocess.list2cmdline([str(executable)]), None, None, True,
                flags, env, str(executable.parent), si)
            if not self.k.AssignProcessToJobObject(self.job, self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            if self.k.ResumeThread(thread) == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            _winapi.CloseHandle(thread)
            thread = None
            for h in inherited:
                _winapi.CloseHandle(h)
                handles.remove(h)
            for name, h, flags, mode in (("stdin", in_write, os.O_WRONLY, "wb"),
                                         ("stdout", out_read, os.O_RDONLY, "rb"),
                                         ("stderr", err_read, os.O_RDONLY, "rb")):
                fd = msvcrt.open_osfhandle(h, flags | os.O_BINARY)
                handles.remove(h)
                setattr(self, name, os.fdopen(fd, mode, buffering=0))
        except BaseException:
            if self.handle:
                self.k.TerminateProcess(self.handle, 2)
            self.kill()
            self.close()
            raise
        finally:
            if thread:
                _winapi.CloseHandle(thread)
            for h in handles:
                _winapi.CloseHandle(h)

    def memory(self):
        info = _ExtendedLimits()
        if not self.job or not self.k.QueryInformationJobObject(
                self.job, 9, ctypes.byref(info), ctypes.sizeof(info), None):
            raise NativeWorkerError("Недоступны Job memory counters")
        return {"job_peak_commit_bytes": info.PeakJobMemoryUsed,
                "process_peak_commit_bytes": info.PeakProcessMemoryUsed}

    def kill(self):
        with self._kill_lock:
            if self.job:
                self.k.CloseHandle(self.job)
                self.job = None

    def close(self):
        import _winapi

        self.kill()
        if self.handle:
            _winapi.WaitForSingleObject(self.handle, 5000)
            _winapi.CloseHandle(self.handle)
            self.handle = None
        for stream in (self.stdin, self.stdout, self.stderr):
            if stream:
                stream.close()


def artifact_envelope(artifact) -> dict:
    return {"channel": artifact.channel, "command": artifact.command,
            "raw_b64": base64.b64encode(artifact.raw).decode("ascii"),
            "locator": artifact.locator, "producer": artifact.producer, "complete": artifact.complete}


class NativeWorker:
    """Один последовательный клиент. cancel() разрешён из другого потока."""
    def __init__(self, executable: Path = DEFAULT_WORKER, *, limits: WorkerLimits = WorkerLimits()):
        limits.validate()
        if str(executable).startswith("\\\\"):
            raise ValueError("Worker должен находиться на локальном диске")
        executable = executable.resolve(strict=True)
        if str(executable).startswith("\\\\"):
            raise ValueError("Worker должен находиться на локальном диске")
        manifest = json.loads(executable.with_name("build.json").read_text(encoding="utf-8"))
        if manifest.get("storage_experiment"):
            raise ValueError("Экспериментальное хранилище не является IPC-worker")
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        if manifest.get("status") != "complete" or manifest.get("binary_sha256") != digest:
            raise ValueError("Хеш/состояние сборки worker не совпадает")
        if runtime := manifest.get("sanitizer_runtime"):
            if Path(runtime["path"]).name != runtime["path"]:
                raise ValueError("Некорректный sanitizer runtime path")
            runtime_hash = hashlib.sha256(executable.with_name(runtime["path"]).read_bytes()).hexdigest()
            if runtime_hash != runtime["sha256"]:
                raise ValueError("Изменён sanitizer runtime")
        self.limits, self.manifest = limits, manifest
        self._lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._messages = queue.Queue(maxsize=8)
        self._writes = queue.Queue(maxsize=2)
        self._fatal = None
        self._closed = False
        self._next_id = 1
        self._active_id = None
        self._cancel_ids = set()
        self._cancel_requested = threading.Event()
        self.stderr = bytearray()
        self.last_metrics = {}
        self._process = _Process(executable, limits)
        self.pid = self._process.pid
        self._threads = [
            threading.Thread(target=self._read, daemon=True, name="native-worker-output"),
            threading.Thread(target=self._write, daemon=True, name="native-worker-input"),
            threading.Thread(target=self._stderr, daemon=True, name="native-worker-stderr"),
        ]
        for t in self._threads:
            t.start()
        try:
            hello = self._wait_message(time.monotonic() + limits.startup_timeout)
            if (hello.get("protocol") != PROTOCOL or hello.get("id") != 0 or hello.get("status") != "ready"
                    or hello.get("schema") != SCHEMA or hello.get("build_id") != manifest["build_id"]
                    or hello.get("privilege") != "non-elevated-non-SYSTEM"):
                raise NativeWorkerError("Неверный handshake worker", category="protocol-error")
            self.hello = hello
        except BaseException:
            self.close()
            raise

    def _fail(self, error):
        self._fatal = error
        self._process.kill()

    @staticmethod
    def _exact(stream, count):
        data = bytearray()
        while len(data) < count:
            chunk = stream.read(count - len(data))
            if not chunk:
                raise NativeWorkerError("Worker закрыл IPC", category="worker-crash")
            data.extend(chunk)
        return bytes(data)

    def _read(self):
        try:
            while not self._closed:
                size = struct.unpack("<I", self._exact(self._process.stdout, 4))[0]
                if not 0 < size <= MAX_FRAME:
                    raise NativeWorkerError("Переполнение IPC frame", category="protocol-error")
                raw = self._exact(self._process.stdout, size)
                started = time.perf_counter()
                msg = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite")))
                del raw
                if not isinstance(msg, dict) or type(msg.get("id")) is not int or msg.get("protocol") != PROTOCOL:
                    raise NativeWorkerError("Некорректный IPC envelope", category="protocol-error")
                if msg.get("status") == "chunk" and (size > 512 * 1024 or
                                                     not isinstance(msg.get("data_b64"), str)):
                    raise NativeWorkerError("Нарушен лимит страницы", category="protocol-error")
                msg["_decode_ms"] = (time.perf_counter() - started) * 1000
                msg["_wire_bytes"] = size + 4
                while not self._closed:
                    try:
                        self._messages.put(msg, timeout=0.1)
                        break
                    except queue.Full:
                        continue
        except Exception as exc:
            if not self._closed:
                self._fail(exc if isinstance(exc, NativeWorkerError) else
                           NativeWorkerError(str(exc), category="protocol-error"))

    def _write(self):
        try:
            while not self._closed:
                try:
                    raw = self._writes.get(timeout=0.1)
                except queue.Empty:
                    continue
                view = memoryview(raw)
                while view and not self._closed:
                    count = self._process.stdin.write(view)
                    if not count:
                        raise OSError("IPC write closed")
                    view = view[count:]
                del view, raw
        except Exception as exc:
            if not self._closed:
                self._fail(NativeWorkerError(str(exc), category="worker-crash"))

    def _stderr(self):
        try:
            while not self._closed:
                data = self._process.stderr.read(65536)
                if not data:
                    break
                remaining = self.limits.stderr_bytes - len(self.stderr)
                self.stderr.extend(data[:remaining])
                if len(data) > remaining:
                    self._fail(NativeWorkerError("Переполнение stderr worker", category="resource-limit"))
        except OSError:
            pass

    def _wait_message(self, deadline):
        while True:
            if self._fatal:
                raise self._fatal
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NativeWorkerError("Таймаут IPC worker", category="timeout")
            try:
                return self._messages.get(timeout=min(remaining, 0.1))
            except queue.Empty:
                continue

    def _identity(self):
        with self._state_lock:
            identity = self._next_id
            self._next_id += 1
            return identity

    def _enqueue(self, msg, timeout=1):
        raw = json.dumps(msg, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(raw) > MAX_FRAME:
            raise ValueError("Запрос превышает лимит IPC frame")
        self._writes.put(struct.pack("<I", len(raw)) + raw, timeout=timeout)
        return len(raw) + 4

    def request(self, operation: str, *, timeout: float | None = None, **data):
        if operation not in {"ping", "canonical", "begin", "restore", "memory",
                             "normalize", "validate", "export", "semantic", "observe_x86", "analyze_semantics",
                             "plan_refinement", "verify_refinement", "gui_home_slots", "gui_stack_bindings"}:
            raise ValueError("Неизвестная операция replay-worker")
        if {"protocol", "id", "op", "timeout_ms"} & data.keys():
            raise ValueError("Зарезервированные поля IPC")
        timeout = self.limits.operation_timeout if timeout is None else timeout
        if isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= 120:
            raise ValueError("Недопустимый таймаут операции")
        with self._lock:
            if self._closed:
                raise NativeWorkerError("Worker закрыт")
            started = time.perf_counter()
            deadline = time.monotonic() + timeout + 1
            encode_start = time.perf_counter()
            try:
                with self._state_lock:
                    identity = self._identity()
                    self._cancel_requested.clear()
                    request_bytes = self._enqueue({"protocol": PROTOCOL, "id": identity, "op": operation,
                                                   "timeout_ms": max(1, int(timeout * 1000)), **data})
                    self._active_id = identity
                encode_ms = (time.perf_counter() - encode_start) * 1000
                parts = bytearray()
                sequence = 0
                decode_ms = 0
                response_bytes = 0
                cancel_deadline = None
                while True:
                    if self._cancel_requested.is_set() and cancel_deadline is None:
                        cancel_deadline = time.monotonic() + 0.5
                    wait_deadline = min(deadline, cancel_deadline) if cancel_deadline else deadline
                    try:
                        msg = self._wait_message(wait_deadline)
                    except NativeWorkerError as exc:
                        if cancel_deadline:
                            raise NativeWorkerError("Операция отменена", category="cancelled") from exc
                        raise
                    if msg["id"] in self._cancel_ids:
                        self._cancel_ids.remove(msg["id"])
                        continue
                    if msg["id"] != identity:
                        raise NativeWorkerError("Неожиданный response ID", category="protocol-error")
                    decode_ms += msg["_decode_ms"]
                    response_bytes += msg["_wire_bytes"]
                    if msg.get("status") == "chunk":
                        if type(msg.get("sequence")) is not int or msg["sequence"] != sequence:
                            raise NativeWorkerError("Неверный порядок страниц", category="protocol-error")
                        try:
                            chunk = base64.b64decode(msg["data_b64"], validate=True)
                        except (ValueError, TypeError, KeyError) as exc:
                            raise NativeWorkerError("Повреждена Base64-страница", category="protocol-error") from exc
                        if not 0 < len(chunk) <= 256 * 1024:
                            raise NativeWorkerError("Нарушен размер страницы", category="protocol-error")
                        if len(parts) + len(chunk) > MAX_RESULT:
                            raise NativeWorkerError("Переполнение результата", category="resource-limit")
                        parts.extend(chunk)
                        del chunk
                        sequence += 1
                        continue
                    if msg.get("status") == "error":
                        raise NativeWorkerError(msg.get("message", "Ошибка worker"),
                                                category=msg.get("category", "worker-error"))
                    if msg.get("status") != "complete":
                        raise NativeWorkerError("Неверный статус worker", category="protocol-error")
                    metrics = msg.get("metrics", {})
                    metrics.update({"request_encode_ms": encode_ms, "response_json_decode_ms": decode_ms,
                                    "request_bytes": request_bytes, "response_bytes": response_bytes})
                    result = msg.get("result")
                    if sequence or operation in {"export", "semantic"}:
                        if (not sequence or not isinstance(result, dict)
                                or type(result.get("chunks")) is not int or result["chunks"] != sequence
                                or type(result.get("bytes")) is not int or result["bytes"] != len(parts)
                                or result.get("sha256") != hashlib.sha256(parts).hexdigest()):
                            raise NativeWorkerError("Повреждён streamed результат", category="protocol-error")
                        decode_start = time.perf_counter()
                        # Release the verified transport buffer BEFORE building Python objects.
                        # json.loads(bytearray) otherwise retains both bytearray and decoded str.
                        try:
                            text = parts.decode("utf-8")
                            parts.clear()
                            result = json.loads(text, parse_constant=lambda _: (
                                _ for _ in ()).throw(ValueError("Nonfinite")))
                            del text
                        except (ValueError, RecursionError) as exc:
                            raise NativeWorkerError("Неверный JSON-снимок", category="protocol-error") from exc
                        metrics["result_decode_ms"] = (time.perf_counter() - decode_start) * 1000
                    metrics["round_trip_ms"] = (time.perf_counter() - started) * 1000
                    self.last_metrics = metrics
                    return result
            except NativeWorkerError as exc:
                # Outcome may be unknown after a late cancellation: never reuse that session.
                if exc.category in {"timeout", "cancelled", "protocol-error", "worker-crash", "resource-limit"}:
                    self.close()
                raise
            finally:
                self._active_id = None

    def begin(self, context):
        return self.request("begin", context=asdict(context) if hasattr(context, "__dataclass_fields__") else context)

    def normalize(self, address, artifacts, *, revision="r0", timeout=None):
        return self.request("normalize", address=address, revision=revision,
                            artifacts=[artifact_envelope(a) for a in artifacts], timeout=timeout)

    def export(self):
        return self.request("export")

    def semantic(self, revision="r0"):
        return self.request("semantic", revision=revision)

    def observe_x86(self, address, *, revision="r0", timeout=None):
        return self.request("observe_x86", address=address, revision=revision, timeout=timeout)

    def analyze_semantics(self, *, revision="r0", trace=False, timeout=None):
        return self.request("analyze_semantics", revision=revision, trace=trace, timeout=timeout)

    def plan_refinement(self, address, engine_context, *, revision="r0"):
        return self.request("plan_refinement", address=address, engine_context=engine_context, revision=revision)

    def verify_refinement(self, plan, *, revision="r1"):
        return self.request("verify_refinement", plan=plan, revision=revision)

    def cancel(self):
        with self._state_lock:
            if self._closed or self._active_id is None:
                return False
            if self._cancel_requested.is_set():
                return True
            identity = self._identity()
            self._cancel_ids.add(identity)
            self._cancel_requested.set()
            try:
                self._enqueue({"protocol": PROTOCOL, "id": identity, "op": "cancel", "target": self._active_id},
                              timeout=0.1)
            except queue.Full:
                pass  # The waiting supervisor still enforces the cancellation deadline and kills its Job.
            return True

    def memory(self):
        return self._process.memory()

    def abort(self):
        """GUI disposal: kill owned Job even between requests; cleanup stays on worker thread."""
        self._process.kill()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._process.kill()
        for thread in self._threads:
            if thread is not threading.current_thread():
                thread.join(timeout=2)
        self._process.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
