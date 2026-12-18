"""Единый листинг одного образа. Псевдокод выдаёт тот же контроллер, что и во вкладке."""
from dataclasses import dataclass
from contextlib import nullcontext
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from analyzer import rizin
from analyzer.native_controller import IMPROVED, RECOVERY, STANDARD, NativeController
from analyzer.native_profile import sha256_file
from analyzer.unpack import Node


@dataclass(frozen=True)
class Listing:
    path: Path
    c: int
    asm: int
    errors: int
    warnings: int

    def summary(self):
        return (f"Функций {self.c + self.asm + self.errors} · C {self.c} · "
                f"ассемблер {self.asm} · без кода {self.errors} · предупреждений {self.warnings}")


def _one_line(value):
    return " ".join(value.replace("\0", " ").splitlines()).strip()


def _comment(line):
    # Обратная косая черта в конце строки склеивает её со следующей даже в комментарии C.
    tail = " ." if line.rstrip().endswith(("\\", "??/")) else ""
    return "// " + line + tail + "\n"


def _label(node):
    name = _one_line(node.name.removesuffix("  " + node.ref))
    return f"{int(node.ref, 16):#x}  {name}"


def _target_stamp(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError("Выберите обычный файл .c.")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def export_listing(controller, nodes: tuple[Node, ...], mode, target: Path, cancel, progress, *, original=None):
    """Запись порциями в соседний временный файл. Смена образа или отмена отменяет весь экспорт."""
    cancel.check()
    if not nodes or mode not in (STANDARD, IMPROVED, RECOVERY):
        raise ValueError("Нет функций для выбранного режима.")
    source = Path(nodes[0].owner)
    digest = nodes[0].native_sha256
    if not digest or any(n.kind != "function" or n.native_sha256 != digest or Path(n.owner) != source
                         for n in nodes):
        raise ValueError("Все функции должны принадлежать одному образу.")
    if target.suffix.lower() != ".c":
        raise ValueError("Для листинга нужно расширение .c.")
    stamp = _target_stamp(target)
    if stamp and (target.samefile(source) or (original and target.samefile(original))):
        raise ValueError("Нельзя заменять исходный файл листингом.")

    guard = controller.export_image(source, digest) if isinstance(controller, NativeController) else nullcontext()
    with guard:
        return _write_listing(controller, nodes, mode, target, cancel, progress, source, digest, stamp)


def _write_listing(controller, nodes, mode, target, cancel, progress, source, digest, stamp):
    def verify_image():
        cancel.check()
        if sha256_file(source) != digest:
            raise rizin.RizinError("Файл изменился. Откройте его заново.")
        cancel.check()

    verify_image()
    title = {STANDARD: "стандартный", IMPROVED: "улучшенный", RECOVERY: "восстановление Ghidra"}[mode]
    header = (_comment("StretchBIT · " + _one_line(source.name))
              + _comment("SHA-256 " + digest)
              + _comment(f"Режим {title} · функций в дереве {len(nodes)}")
              + _comment("Восстановленный псевдокод Ghidra для чтения. Компиляция не гарантируется.")
              + _comment("ASM — ассемблер вместо C. ERR — получить код не удалось."))
    if len(nodes) == rizin.MAX_FUNCTIONS:
        header += _comment("Достигнут предел списка функций. В файле могут быть другие функции.")
    header += "\n// Оглавление\n//      Строка  Вид  Адрес и имя\n"
    counts = {"C": 0, "ASM": 0, "ERR": 0}
    warnings = 0
    # Оглавление фиксированной ширины заполняется после записи, без хранения всех тел в памяти.
    positions = []
    def index_row(node, line=0, kind=""):
        return _comment(f"{line:11}  {kind:3}  {_label(node)}").encode("utf-8")

    stream = NamedTemporaryFile(dir=target.parent, suffix=".tmp", delete=False)
    try:
        with stream:
            stream.write(header.encode("utf-8"))
            start = stream.tell()
            for node in nodes:
                stream.write(index_row(node))
            end = stream.tell()
            stream.write(b"\n")
            line = header.count("\n") + len(nodes) + 2
            for i, node in enumerate(nodes, 1):
                cancel.check()
                progress(i, len(nodes), node.ref)
                try:
                    text, lang, note = controller.render(node, mode, cancel)
                except rizin.RizinError as exc:
                    # Отдельный сбой pdg/pdf не должен лишать листинга остальных функций.
                    verify_image()
                    if not exc.command.startswith(("pdg ", "pdgj ", "pdf ")):
                        raise
                    text, lang, note = exc.message, "", "Ошибка Rizin"
                cancel.check()
                kind = {"c": "C", "asm": "ASM"}.get(lang, "ERR") if text.strip() else "ERR"
                counts[kind] += 1
                positions.append((line, kind))
                heading = _comment(f"──── {i}/{len(nodes)} · {kind} · {_label(node)}")
                if note:
                    heading += _comment(_one_line(note))
                stream.write(heading.encode("utf-8"))
                line += heading.count("\n")
                if kind == "C":
                    warnings += text.count("WARNING:")
                    stream.write(text.encode("utf-8"))
                    line += text.count("\n")
                    if not text.endswith("\n"):
                        stream.write(b"\n")
                        line += 1
                else:
                    for j, part in enumerate(text.splitlines()):
                        if j % 1024 == 0:
                            cancel.check()
                        stream.write(_comment(part).encode("utf-8"))
                        line += 1
                stream.write(b"\n")
                line += 1
            if counts["ERR"] == len(nodes):
                raise rizin.RizinError("Не удалось получить код ни одной функции.")
            result = Listing(target, counts["C"], counts["ASM"], counts["ERR"], warnings)
            stream.write(_comment(result.summary()).encode("utf-8"))
            stream.seek(start)
            for node, (line, kind) in zip(nodes, positions, strict=True):
                stream.write(index_row(node, line, kind))
            if stream.tell() != end:
                raise ValueError("Не удалось записать оглавление.")
        verify_image()
        if _target_stamp(target) != stamp:
            raise OSError("Файл назначения изменился во время экспорта. Сохраните под другим именем.")
        cancel.check()
        os.replace(stream.name, target)
        return result
    finally:
        Path(stream.name).unlink(missing_ok=True)
