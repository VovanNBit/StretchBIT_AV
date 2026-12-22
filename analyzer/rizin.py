"""Стандартная native-декомпиляция Rizin + rz-ghidra, профиль rizin-standard-v1.

Файл не запускается. Алгоритм baseline остаётся aa/aaa → pdg, без уточнений.
IPC ограничен по времени/размеру; stdout и stderr не теряются молча.
"""
from __future__ import annotations

import errno
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from analyzer.native_profile import BASELINE, sha256_file
from analyzer.unpack import NO_WINDOW, TOOLS

_PACKAGED = getattr(sys, "frozen", False)
RIZIN_DIR = TOOLS / "rizin" / ("bin" if _PACKAGED else "")
RIZIN = RIZIN_DIR / "rizin.exe"
SLEIGH = TOOLS / "rizin/lib/rizin/plugins/rz_ghidra_sleigh"
_BUILD = Path(__file__).resolve().parents[1] / "build"
RECOVERY_SDK = TOOLS / "rizin" if _PACKAGED else _BUILD / "native-bridge-20261214/prefix"
RECOVERY_PLUGIN = (RECOVERY_SDK / "lib/rizin/plugins/core_ghidra.dll" if _PACKAGED
                   else _BUILD / "rc2-native/plugin/core_ghidra.dll")
if not _PACKAGED and not RECOVERY_PLUGIN.is_file():
    RECOVERY_PLUGIN = _BUILD / "ghidra-recovery/obj/core_ghidra.dll"
RECOVERY_SLEIGH = RECOVERY_SDK / "lib/rizin/plugins/rz_ghidra_sleigh"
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
        self.stderr: bytes = b""
        self.stderr_truncated = False
        self.stderr_error = ""


def quote(value: str) -> str:
    """Один аргумент языка команд Rizin, не shell-экранирование."""
    if any(ch in value for ch in "\r\n\x00") or ("'" in value and '"' in value):
        raise ValueError("Небезопасный аргумент команды Rizin")
    return f"'{value}'" if "'" not in value else f'"{value}"'


def available() -> bool:
    return RIZIN.is_file() and SLEIGH.is_dir()


def recovery_available():
    return (RECOVERY_PLUGIN.is_file()
            and (RECOVERY_SDK / "bin/rizin.exe").is_file() and RECOVERY_SLEIGH.is_dir())


def with_diagnostics(code: str, diagnostics: str) -> str:
    # Удаляем управляющие последовательности терминала только при отображении.
    # В stderr_bytes и diagnostics по-прежнему хранится оригинал.
    diagnostics = ANSI.sub("", diagnostics)
    if not diagnostics.strip():
        return code
    return code + "\n// Диагностика Rizin (stderr всей сессии):\n" + "\n".join(
        "// " + line for line in diagnostics.splitlines()) + "\n"


def gui_string_settings(path: Path):
    """У PE режим auto использует лимит плагина 10 МиБ вместо настройки Rizin."""
    limit = 16 * 1024**2
    size = path.stat().st_size
    if 10 * 1024**2 < size <= limit:
        with path.open("rb") as stream:
            if stream.read(2) == b"MZ":
                stream.seek(60)
                offset = int.from_bytes(stream.read(4), "little")
                if 64 <= offset <= size - 24:
                    stream.seek(offset)
                    if stream.read(4) == b"PE\0\0":
                        return ("str.search.mode=rosections", f"search.str.max_region_size={limit}")
    return ()


class RizinSession:
    def __init__(self, path: Path, *, limits: SessionLimits | None = None, cancel=None, gui=False, recovery=False):
        self.path = Path(path).resolve()
        self.input_sha256 = sha256_file(self.path)
        self.profile = BASELINE
        self.limits = limits or SessionLimits()
        self.lock = threading.RLock()
        self.analyzed = False
        self.analysis_command = self.profile.analysis_command(self.path.stat().st_size)
        self._closed = threading.Event()
        self._abort_requested = False
        self._frames: queue.Queue[bytes | RizinError] = queue.Queue(maxsize=2)
        self._stdout_lock = threading.Lock()
        self._pending = bytearray()
        self._stderr_lock = threading.Lock()
        self._stderr = bytearray()
        self.stderr_truncated = False
        self.stderr_error = ""
        # Все GUI-сеансы, включая проверку уточнений, используют один и тот же движок.
        # Штатный SDK нужен только для независимых проверок из исходников.
        recovery = recovery or _PACKAGED or (gui and recovery_available())
        self.recovery = recovery
        args = [str(RIZIN), "-N", "-q0"]
        cwd, env = RIZIN_DIR, None
        if recovery:
            if not recovery_available():
                raise RizinError("Неполный комплект декомпилятора Ghidra")
            cwd = RECOVERY_SDK / "bin"
            args = [str(cwd / "rizin.exe"), "-NN", "-q0"]
            env = dict(os.environ, RZ_NOPLUGINS="1")
            if _PACKAGED:
                # Переносимый Rizin ищет share относительно своего bin даже в пути с кириллицей.
                env["STRETCHBIT_RZ_BUNDLED"] = "1"
            env["PATH"] = os.pathsep.join((str(cwd), str(RECOVERY_SDK / "lib"), env["PATH"]))
        settings = self.profile.settings
        if gui:
            settings = (*settings, *gui_string_settings(self.path))
        for setting in settings:
            args.extend(("-e", setting))
        args.append(str(self.path))
        self.proc = subprocess.Popen(
            args, cwd=str(cwd), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, creationflags=NO_WINDOW if os.name == "nt" else 0)
        self._cancel_binding = None
        self._readers = [
            threading.Thread(target=self._stdout_reader, daemon=True, name="rizin-stdout"),
            threading.Thread(target=self._stderr_reader, daemon=True, name="rizin-stderr"),
        ]
        for reader in self._readers:
            reader.start()
        try:
            if cancel is not None:
                self._cancel_binding = cancel.bind(self.abort)
                self._cancel_binding.__enter__()
            self.startup_stdout = self._read(self.limits.startup_timeout, "<startup>")
            if recovery:
                plugin = Path("../lib/rizin/plugins/core_ghidra.dll") if _PACKAGED else RECOVERY_PLUGIN
                self.cmd("L " + quote(plugin.as_posix()))
                if self.cmd("e ghidra.recover").strip() != "false":
                    raise RizinError("Не удалось загрузить модифицированный плагин Ghidra")
                self.cmd("e ghidra.recover=true")
                if self.cmd("e ghidra.recover").strip() != "true":
                    raise RizinError("Плагин не включил восстановление")
            sleigh = RECOVERY_SLEIGH if recovery else SLEIGH
            if _PACKAGED:
                sleigh = Path("../lib/rizin/plugins/rz_ghidra_sleigh")
            if recovery and not _PACKAGED and json.loads(self.cmd("iIj")).get("arch") == "arm":
                sleigh = SLEIGH  # локальный SDK содержит только описания x86
            self.cmd("e ghidra.sleighhome=" + quote(sleigh.as_posix()))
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
            self.abort()
            raise RizinError(f"Таймаут Rizin ({timeout:g} с): {command}", command=command,
                             partial=self._partial()) from None
        if isinstance(frame, RizinError):
            frame.command = command
            self.abort()
            raise frame
        return frame

    def command(self, command: str, *, timeout: float | None = None) -> CommandOutput:
        if any(ch in command for ch in "\r\n\x00") or len(command.encode("utf-8")) > 4096:
            raise ValueError("Недопустимая команда Rizin")
        timeout = self.limits.command_timeout if timeout is None else timeout
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Недопустимый таймаут Rizin")
        with self.lock:
            if self._closed.is_set() or self._abort_requested or self.proc.poll() is not None:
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

    def abort(self) -> None:
        """Только сигнал owned process; не берёт command lock и не ждёт завершения."""
        # На Windows poll() ещё может вернуть None сразу после kill().
        self._abort_requested = True
        try:
            if self.proc.poll() is None:
                self.proc.kill()
        except OSError:
            pass

    def detach_cancellation(self):
        """Передать session из startup token в отдельную per-operation подписку."""
        if self._cancel_binding is not None:
            binding, self._cancel_binding = self._cancel_binding, None
            binding.__exit__(None, None, None)

    def close(self) -> None:
        with self.lock:
            if self._closed.is_set():
                return
            try:
                if not self._abort_requested and self.proc.poll() is None:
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
                with ExitStack() as cleanup:
                    if self._cancel_binding is not None:
                        binding, self._cancel_binding = self._cancel_binding, None
                        # Отмена уже выражена ошибкой IPC; cleanup не заменяет её.
                        cleanup.callback(binding.__exit__, Exception, Exception(), None)
                    cleanup.callback(self.proc.stderr.close)
                    cleanup.callback(self.proc.stdout.close)
                    try:
                        self.proc.stdin.close()
                    except OSError as exc:
                        # close() сбрасывает остаток буфера. В Windows разрыв канала даёт EINVAL.
                        broken = isinstance(exc, BrokenPipeError) or (os.name == "nt" and exc.errno == errno.EINVAL)
                        if self.proc.returncode is None or not broken:
                            raise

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

    def gui_code(self, addr: int) -> tuple[str, tuple[str, ...]]:
        """У pdgj ошибки и текст относятся к одному адресу. stderr остаётся у сессии."""
        with self.lock:
            raw = self.cmd(f"pdgj @ {addr:#x}")
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                data = None
            if isinstance(data, dict):
                errors = data.get("errors", [])
                if isinstance(errors, list) and all(isinstance(s, str) for s in errors):
                    if errors:
                        return "", tuple(errors)
                    if isinstance(data.get("code"), str):
                        return clean(data["code"])[0], ()
            # Совместимость с версией плагина без структурированного ответа.
            return self.decompile_result(addr).code, ()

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
