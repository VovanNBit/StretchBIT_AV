"""Единая декомпиляция с проверяемыми уточнениями и ограниченным кэшем."""
from collections import OrderedDict
from contextlib import contextmanager
import json
import os
from pathlib import Path
import threading

from analyzer import native_integration, rizin
from analyzer.native_profile import BASELINE, sha256_file
from analyzer.unpack import Node

STANDARD = "standard"
IMPROVED = "improved"
RECOVERY = "ghidra-recovery"
PROFILE = native_integration.PROFILE + "/rizin-parameter-unlock-v3/unused-win64-v1/rejected-proto-v1"


def warning_note(text):
    warnings = [line for line in text.splitlines() if "WARNING:" in line]
    if not warnings:
        return ""
    issues = []
    for fragments, title in (
        (("Bad instruction", "bad instruction data"), "есть нераспознанные инструкции"),
        (("overlaps instruction",), "границы инструкций пересекаются"),
        (("spacebase", "stack pointer"), "стек восстановлен частично"),
        (("ProtoModel",), "часть аргументов не согласуется с моделью вызова"),
        (("Removing unreachable block",), "пропущены недостижимые блоки"),
        (("Do nothing block with infinite loop",), "обнаружен пустой цикл"),
        (("should be unmapped", "overlap other"), "есть спорные привязки переменных"),
        (("Type propagation",), "часть типов не удалось восстановить"),
    ):
        if any(part in line for line in warnings for part in fragments):
            issues.append(title)
    if not issues:
        return ""
    label = "Неполный псевдокод" if "halt_baddata(" in text else "Проверьте результат"
    return label + " — " + ", ".join(issues) + ". "


class NativeController:
    def __init__(self, *, max_entries=32, max_bytes=8 * 1024**2):
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self._cache = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self._generation = 0
        self._engine = None
        self._image = None
        self._listing = threading.local()

    @contextmanager
    def export_image(self, source, digest):
        """Для одной задачи экспорта закрепить прочитанный образ против записи и замены."""
        if os.name != "nt":
            yield
            return
        from service import winapi
        path = source.resolve()
        try:
            handle = winapi.open_file(str(path), winapi.GENERIC_READ, winapi.FILE_SHARE_READ,
                                      winapi.OPEN_EXISTING)
        except OSError:
            # Не удалось зафиксировать файл — сохраняем полные проверки каждой функции.
            yield
            return
        try:
            winapi.check_disk_file(handle)
            fd = winapi.fd_from_handle(handle, write=False)
        except BaseException:
            winapi.close(handle)
            raise
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not info.st_ino or not os.path.samestat(info, path.stat()):
                yield
                return
            # Начальный и конечный SHA-256 выполняются внутри этой блокировки в export_listing.
            self._listing.locked = (path, info, digest)
            try:
                yield
            finally:
                del self._listing.locked

    def _digest(self, path):
        locked = getattr(self._listing, "locked", None)
        if not locked:
            return sha256_file(path)
        source, info, digest = locked
        now = path.stat()
        if (path != source or not os.path.samestat(info, now) or
                (now.st_size, now.st_mtime_ns) != (info.st_size, info.st_mtime_ns)):
            raise rizin.RizinError("Файл изменился во время экспорта")
        return digest

    def clear(self):
        with self._lock:
            self._generation += 1
            self._cache.clear()
            self._bytes = 0
            engine, self._engine = self._engine, None
            self._image = None
        if engine is not None:
            engine.abort()
            threading.Thread(target=engine.close, daemon=True, name="native-cleanup").start()

    def _standard_session(self, path, digest, cancel, recovery=False):
        """Одна owned baseline-сессия; GUI вызывает операции через single-flight executor."""
        with self._lock:
            engine = self._engine
            image = self._image
            generation = self._generation
        identity = (str(path), digest, recovery)
        if engine is not None and (image != identity or engine.proc.poll() is not None):
            engine.close()
            engine = None
        if engine is None:
            engine = rizin.RizinSession(path, cancel=cancel, gui=True, recovery=recovery)
            try:
                engine.detach_cancellation()
                cancel.check()
                with self._lock:
                    if generation != self._generation:
                        raise rizin.RizinError("Контекст baseline уже сменился")
                    self._engine = engine
                    self._image = identity
            except Exception:
                engine.close()
                raise
        return engine

    def file_messages(self, node):
        if node is None or not node.native_sha256:
            return ""
        with self._lock:
            engine, image = self._engine, self._image
        if engine is None or image[1] != node.native_sha256:
            return ""
        return rizin.ANSI.sub("", engine.diagnostics).strip()

    def functions(self, node, cancel):
        cancel.check()
        path = Path(node.path).resolve()
        digest = sha256_file(path)
        engine = self._standard_session(path, digest, cancel)
        with cancel.bind(engine.abort):
            funcs = engine.functions()
        if sha256_file(path) != digest:
            raise rizin.RizinError("Файл изменился во время поиска функций")
        cancel.check()
        node.native_sha256 = digest
        notes = {0: "Точка входа или main — начните отсюда",
                 1: "Экспортируемая или известная по символам функция",
                 2: "Библиотечная функция, узнана по сигнатурам (sigdb)"}
        nodes = [Node(f"{f['name']}  {f['addr']:#x}", "function", size=f["size"], note=notes.get(f.get("rank"), ""),
                      lang="c", ref=f"{f['addr']:#x}", owner=node.path, native_sha256=digest) for f in funcs]
        return nodes, f"Функций: {len(nodes)}"

    def _try_improve(self, path, digest, address, shown, cancel):
        engine = self._standard_session(path, digest, cancel)
        with cancel.bind(engine.abort):
            if not engine.analyzed:
                engine.functions()
        policy = native_integration.gui_preflight(engine, address, shown, cancel)
        cancel.check()
        if policy == "unsupported":
            return shown, "Для этой функции нет поддерживаемых уточнений."
        if policy == "no-input":
            return shown, "Нет подтверждённых уточнений."
        if policy == "home":
            output = native_integration.gui_home_result(path, address, digest, shown, cancel)
            if output is not None:
                removed = shown.count("ProtoModel") - output.code.count("ProtoModel")
                if removed:
                    return output.code, (f"Сняты отклонённые Ghidra привязки аргументов ({removed}). "
                                         "Сигнатура не уточнена.")
                return output.code, "Сняты неиспользуемые привязки стека."
        elif policy == "fp":
            result = native_integration.decompile_experimental(path, address, cancel=cancel)
            if (result.applied and result.baseline.code == shown and result.result.code.strip()
                    and result.result.diagnostics == result.baseline.diagnostics
                    and result.result.code != result.baseline.code):
                return result.result.code, "Уточнены параметры с плавающей точкой."
        return shown, "Проверка отклонила изменение."

    def render(self, node, mode, cancel, preview=None):
        if mode not in (STANDARD, IMPROVED, RECOVERY):
            raise ValueError("Неизвестный режим")
        cancel.check()
        path = Path(node.owner).resolve()
        digest = self._digest(path)
        if node.native_sha256 and node.native_sha256 != digest:
            raise rizin.RizinError("Файл изменился. Откройте его заново.")
        key = (digest, int(node.ref, 16), mode, PROFILE if mode == IMPROVED else BASELINE.id)
        with self._lock:
            generation = self._generation
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                cancel.check()
                return cached[0]
        cacheable = True
        if mode == IMPROVED:
            shown, lang, note = self.render(node, STANDARD, cancel)
            cancel.check()
            if lang != "c" or "WARNING: Partial result:" in shown:
                return shown, lang, note
            if preview:
                preview(shown, lang, note + " Проверяю возможные уточнения…")
            cancel.check()
            try:
                text, reason = self._try_improve(path, digest, key[1], shown, cancel)
                note = reason + " "
            except Exception as exc:
                cancel.check()
                cacheable = False
                text = shown
                note = f"Код Ghidra. Уточнение недоступно ({type(exc).__name__}). "
        elif mode == RECOVERY:
            text, lang, note = self._baseline(node, cancel, recovery=True)
        else:
            text, lang, note = self._baseline(node, cancel)
        cancel.check()
        if self._digest(path) != digest:
            raise rizin.RizinError("Файл изменился во время анализа; результат отброшен")
        if lang == "c":
            count = text.count("WARNING:")
            if mode == IMPROVED and text != shown:
                note += f"Предупреждения: {shown.count('WARNING:')} → {count}. "
            elif count:
                note += f"Предупреждений: {count}. "
            if count:
                note += warning_note(text)
        value = (text, lang, note + "Имена и типы могут быть неточными.")
        size = sum(len(part.encode("utf-8")) for part in value)
        with self._lock:
            cancel.check()
            if cacheable and generation == self._generation and size <= self.max_bytes:
                previous = self._cache.pop(key, None)
                if previous:
                    self._bytes -= previous[1]
                self._cache[key] = (value, size)
                self._bytes += size
                while len(self._cache) > self.max_entries or self._bytes > self.max_bytes:
                    self._bytes -= self._cache.popitem(last=False)[1][1]
        return value

    def _baseline(self, node, cancel, recovery=False):
        cancel.check()
        path = Path(node.owner).resolve()
        engine = self._standard_session(path, self._digest(path), cancel, recovery)
        with cancel.bind(engine.abort):
            if recovery and not engine.analyzed:
                if engine.input_sha256 != node.native_sha256 or json.loads(engine.cmd("iIj")).get("arch") != "x86":
                    raise rizin.RizinError("Восстановление требует исходный образ x86 или x64")
                engine.recovery_entries = {f["addr"] for f in engine.functions()}
            elif not engine.analyzed:
                engine.functions()
            address = int(node.ref, 16)
            if recovery and address not in engine.recovery_entries:
                raise rizin.RizinError("В отдельной сборке отсутствует эта точка входа")
            code, errors = engine.gui_code(address)
            if code.strip():
                if "WARNING: Partial result: Flow exceeded" in code:
                    return code, "c", "Частичный код Ghidra. Повторный разбор ограничен 256 инструкциями. "
                if "WARNING: Partial result: Overlapping input" in code:
                    return code, "c", "Частичный код Ghidra. Обращение через границу стека оставлено в памяти. "
                return code, "c", "Код Ghidra. "
            note = "Ghidra не вернула псевдокод этой функции. "
            if any("Flow exceeded maximum allowable instructions" in s for s in errors):
                note = "Ghidra достигла лимита инструкций при разборе этой функции. "
            elif any("Overlapping input varnodes" in s for s in errors):
                note = "Ghidra обнаружила пересекающиеся входные переменные. "
            asm = engine.disassemble(address)
            details = "".join(f"; {line}\n" for error in errors for line in error.splitlines())
            if not asm.strip():
                return details or note, "", note + "Дизассемблирование также не удалось. "
            return details + asm, "asm", note + "Показан ассемблер. "
