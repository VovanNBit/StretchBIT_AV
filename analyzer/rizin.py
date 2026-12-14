"""Стандартная native-декомпиляция Rizin + rz-ghidra, профиль rizin-standard-v1.

Файл не запускается. Алгоритм baseline остаётся aa/aaa → pdg, без уточнений.
IPC ограничен по времени/размеру; stdout и stderr не теряются молча.
"""
from __future__ import annotations

import json
import math
import os
import queue
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from analyzer.native_profile import BASELINE, sha256_file
from analyzer.unpack import NO_WINDOW, TOOLS

RIZIN_DIR = TOOLS / "rizin"
RIZIN = RIZIN_DIR / "rizin.exe"
SLEIGH = RIZIN_DIR / "lib" / "rizin" / "plugins" / "rz_ghidra_sleigh"
FULL_ANALYSIS_LIMIT = BASELINE.full_analysis_limit
MAX_FUNCTIONS = BASELINE.max_functions
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

_sessions: dict[str, RizinSession] = {}
_registry_lock = threading.Lock()


@dataclass(frozen=True)
class SessionLimits:
    command_timeout: float = 30
    analysis_timeout: float = 120
    startup_timeout: float = 20
    max_response: int = 16 * 1024 * 1024
    max_stderr: int = 4 * 1024 * 1024

    def __post_init__(self):
        for value in (self.command_timeout, self.analysis_timeout, self.startup_timeout,
                      self.max_response, self.max_stderr):
            if not math.isfinite(value) or value <= 0:
                raise ValueError("Лимиты Rizin должны быть положительными и конечными")
        if any(not isinstance(value, int) or isinstance(value, bool)
               for value in (self.max_response, self.max_stderr)):
            raise ValueError("Размеры буферов Rizin должны быть целыми числами")


@dataclass(frozen=True)
class CommandOutput:
    command: str
    stdout: bytes
    elapsed: float

    @property
    def text(self) -> str:
        return ANSI.sub("", self.stdout.decode("utf-8", "replace"))


@dataclass(frozen=True)
class Decompilation:
    profile: str
    address: int
    raw_stdout: bytes
    code: str
    warnings: tuple[str, ...]
    diagnostics: str  # stderr всей сессии: у двух pipe нет общей границы команды
    elapsed: float

    def display(self) -> str:
        return with_diagnostics(self.code, self.diagnostics)


class RizinError(RuntimeError):
    def __init__(self, message: str, *, command: str = "", partial: bytes = b""):
        super().__init__(message)
        self.message = message
        self.command = command
        self.partial = partial
        self.stderr = b""
        self.stderr_truncated = False
        self.stderr_error = ""


def quote(value: str) -> str:
    """Один аргумент языка команд Rizin, не shell-экранирование."""
    if any(ch in value for ch in "\r\n\x00") or ("'" in value and '"' in value):
        raise ValueError("Небезопасный аргумент команды Rizin")
    return f"'{value}'" if "'" not in value else f'"{value}"'


def available() -> bool:
    return RIZIN.is_file() and SLEIGH.is_dir()


def with_diagnostics(code: str, diagnostics: str) -> str:
    if not diagnostics.strip():
        return code
    return code + "\n// Диагностика Rizin (stderr всей сессии):\n" + "\n".join(
        "// " + line for line in diagnostics.splitlines()) + "\n"


class RizinSession:
    def __init__(self, path: Path, *, limits: SessionLimits | None = None):
        self.path = Path(path).resolve()
        self.input_sha256 = sha256_file(self.path)
        self.profile = BASELINE
        self.limits = limits or SessionLimits()
        self.lock = threading.RLock()
        self.analyzed = False
        self.analysis_command = self.profile.analysis_command(self.path.stat().st_size)
        self._closed = threading.Event()
        self._frames: queue.Queue[bytes | RizinError] = queue.Queue(maxsize=2)
        self._stdout_lock = threading.Lock()
        self._pending = bytearray()
        self._stderr_lock = threading.Lock()
        self._stderr = bytearray()
        self.stderr_truncated = False
        self.stderr_error = ""
        args = [str(RIZIN), "-N", "-q0"]
        for setting in self.profile.settings:
            args.extend(("-e", setting))
        args.append(str(self.path))
        self.proc = subprocess.Popen(
            args, cwd=str(RIZIN_DIR), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, creationflags=NO_WINDOW if os.name == "nt" else 0)
        self._readers = [
            threading.Thread(target=self._stdout_reader, daemon=True, name="rizin-stdout"),
            threading.Thread(target=self._stderr_reader, daemon=True, name="rizin-stderr"),
        ]
        for reader in self._readers:
            reader.start()
        try:
            self.startup_stdout = self._read(self.limits.startup_timeout, "<startup>")
            self.cmd("e ghidra.sleighhome=" + quote(str(SLEIGH).replace("\\", "/")))
            for setting in self.profile.plugin_settings:
                self.cmd("e " + setting)
            if sha256_file(self.path) != self.input_sha256:
                raise RizinError("Файл изменился при открытии Rizin")
        except Exception as exc:
            self.close()
            self._attach_diagnostics(exc)
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

    def _put_frame(self, frame: bytes | RizinError):
        while not self._closed.is_set():
            try:
                self._frames.put(frame, timeout=0.1)
                return
            except queue.Full:
                continue

    def _stdout_reader(self):
        try:
            while not self._closed.is_set():
                chunk = self.proc.stdout.read1(65536)
                if not chunk:
                    self._put_frame(RizinError("Rizin завершился до конца ответа", partial=self._partial()))
                    return
                parts = chunk.split(b"\x00")
                for index, part in enumerate(parts):
                    with self._stdout_lock:
                        remaining = self.limits.max_response - len(self._pending)
                        self._pending.extend(part[:remaining])
                    if len(part) > remaining:
                        self._put_frame(RizinError("Ответ Rizin превысил лимит", partial=self._partial()))
                        return
                    if index < len(parts) - 1:
                        self._put_frame(self._partial())
                        with self._stdout_lock:
                            self._pending.clear()
        except (OSError, ValueError) as exc:
            self._put_frame(RizinError(f"Ошибка чтения Rizin: {exc}", partial=self._partial()))

    def _partial(self) -> bytes:
        with self._stdout_lock:
            return bytes(self._pending)

    def _stderr_reader(self):
        try:
            while chunk := self.proc.stderr.read1(65536):
                with self._stderr_lock:
                    remaining = self.limits.max_stderr - len(self._stderr)
                    self._stderr.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        self.stderr_truncated = True
        except (OSError, ValueError) as exc:
            if not self._closed.is_set():
                self.stderr_error = str(exc)

    @property
    def stderr_bytes(self) -> bytes:
        with self._stderr_lock:
            return bytes(self._stderr)

    @property
    def diagnostics(self) -> str:
        text = self.stderr_bytes.decode("utf-8", "replace")
        if self.stderr_truncated:
            text += "\n[Диагностика неполная: stderr превысил лимит]\n"
        if self.stderr_error:
            text += f"\n[Ошибка чтения stderr: {self.stderr_error}]\n"
        return text

    def _read(self, timeout: float, command: str) -> bytes:
        try:
            frame = self._frames.get(timeout=timeout)
        except queue.Empty:
            self.proc.kill()
            raise RizinError(f"Таймаут Rizin ({timeout:g} с): {command}", command=command,
                             partial=self._partial()) from None
        if isinstance(frame, RizinError):
            frame.command = command
            self.proc.kill()
            raise frame
        return frame

    def command(self, command: str, *, timeout: float | None = None) -> CommandOutput:
        if any(ch in command for ch in "\r\n\x00") or len(command.encode("utf-8")) > 4096:
            raise ValueError("Недопустимая команда Rizin")
        timeout = self.limits.command_timeout if timeout is None else timeout
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Недопустимый таймаут Rizin")
        with self.lock:
            if self._closed.is_set() or self.proc.poll() is not None:
                self.close()
                error = RizinError("Rizin завершился", command=command)
                self._attach_diagnostics(error)
                raise error
            started = time.perf_counter()
            try:
                self.proc.stdin.write(command.encode("utf-8") + b"\n")
                self.proc.stdin.flush()
                stdout = self._read(timeout, command)
            except (OSError, RizinError) as exc:
                self.close()
                if isinstance(exc, RizinError):
                    self._attach_diagnostics(exc)
                    raise
                error = RizinError(f"Ошибка IPC Rizin: {exc}", command=command)
                self._attach_diagnostics(error)
                raise error from exc
            return CommandOutput(command, stdout, time.perf_counter() - started)

    def _attach_diagnostics(self, exc: Exception):
        if isinstance(exc, RizinError):
            exc.stderr = self.stderr_bytes
            exc.stderr_truncated = self.stderr_truncated
            if self.diagnostics.strip():
                exc.args = (exc.message + "\n" + self.diagnostics,)

    def cmd(self, command: str, *, timeout: float | None = None) -> str:
        return self.command(command, timeout=timeout).text

    def close(self) -> None:
        with self.lock:
            if self._closed.is_set():
                return
            try:
                if self.proc.poll() is None:
                    self.proc.stdin.write(b"q!\n")
                    self.proc.stdin.flush()
                self.proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait(timeout=2)
            finally:
                self._closed.set()
                for reader in self._readers:
                    reader.join(timeout=2)
                for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                    pipe.close()

    def functions(self) -> list[dict]:
        # Одна транзакция: другой поток не должен вклиниться между анализом и чтением.
        with self.lock:
            if not self.analyzed:
                self.cmd(self.analysis_command, timeout=self.limits.analysis_timeout)
                self.analyzed = True
            raw = self.cmd("aflj")
            try:
                items = json.loads(raw)
                if not isinstance(items, list):
                    raise ValueError("ожидался список")
            except ValueError as exc:
                raise RizinError(f"Некорректный aflj: {exc}", partial=raw.encode()) from exc
            entry = self._entry()
            result = []
            for f in items[:MAX_FUNCTIONS]:
                name = f.get("name", "")
                result.append({"name": name, "addr": int(f.get("offset", 0)),
                               "size": int(f.get("size", 0)), "rank": _rank(name, f, entry)})
            result.sort(key=lambda f: (f["rank"], f["addr"]))
            return result

    def _entry(self) -> int:
        try:
            return int(json.loads(self.cmd("iej") or "[]")[0]["vaddr"])
        except (ValueError, LookupError, TypeError):
            return -1

    def decompile_result(self, addr: int) -> Decompilation:
        with self.lock:
            output = self.command(f"pdg @ {addr:#x}")
            code, _ = clean(output.text)
            warnings = tuple(line for line in code.splitlines() if "WARNING:" in line)
            return Decompilation(self.profile.id, addr, output.stdout, code, warnings,
                                 self.diagnostics, output.elapsed)

    def decompile(self, addr: int) -> tuple[str, int]:
        """Совместимый интерфейс: полный код/диагностика и число видимых предупреждений."""
        result = self.decompile_result(addr)
        return result.display(), len(result.warnings)

    def disassemble(self, addr: int) -> str:
        return self.cmd(f"pdf @ {addr:#x}").replace("\r\n", "\n")


def clean(text: str) -> tuple[str, int]:
    """Только нормализация переводов строк. Ни одно предупреждение не удаляется."""
    text = text.replace("\r\n", "\n")
    return text, sum("WARNING:" in line for line in text.splitlines())


def _rank(name: str, f: dict, entry: int) -> int:
    low = name.lower()
    if f.get("offset") == entry or low in ("entry0", "main", "sym.main", "winmain",
                                         "sym.winmain", "dllmain", "sym.dllmain"):
        return 0
    if low.startswith(("sym.", "exp.")):
        return 1
    if low.startswith("fcn."):
        return 3
    return 2


def session(path: str | Path) -> RizinSession:
    resolved = Path(path).resolve()
    key = os.path.normcase(str(resolved))
    digest = sha256_file(resolved)
    with _registry_lock:
        s = _sessions.get(key)
        if s is not None and (s.proc.poll() is not None or s.input_sha256 != digest):
            s.close()
            s = None
        if s is None:
            s = _sessions[key] = RizinSession(resolved)
        return s


def close_all() -> None:
    with _registry_lock:
        sessions = list(_sessions.values())
        _sessions.clear()
    for s in sessions:
        s.close()


def decompile_experimental(path, address, *, worker_path=None, limits=None):
    """Явный default-off режим; registry/baseline session не изменяется."""
    from analyzer.native_integration import INTEGRATION_WORKER, decompile_experimental as run
    return run(path, address, worker_path=worker_path or INTEGRATION_WORKER, limits=limits)
