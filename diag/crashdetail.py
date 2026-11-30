"""Расширенная локальная расшифровка стеков; память/locals/документы не читаются."""
import platform
import re
import sys

from diag import sourceindex
from diag.anon import scrub


def describe(folders):
    index = sourceindex.load()
    sections = []
    for folder in sorted(set(folders), key=str):
        for filename in ("crash.log", "service-crash.log", "app.log", "service.log"):
            path = folder / filename
            try:
                import privatefiles
                privatefiles._check_path(path)
                with path.open("rb") as stream:
                    stream.seek(0, 2)
                    stream.seek(max(0, stream.tell() - 256 * 1024))
                    text = stream.read(256 * 1024).decode("utf-8", "replace")
            except OSError:
                continue
            frames = []
            thread = ""
            for row, frame in sourceindex.frames(text, index):
                if re.match(r"(?:Current thread|Thread|Stack|Windows fatal exception|Fatal Python error)", row):
                    thread = scrub(row[:512])
                if frame:
                    frame["function"] = scrub(frame["function"])
                    frames.append({"thread": thread, **frame})
            reasons = [scrub(row[:1024]) for row in text.splitlines() if re.search(
                r"Fatal Python error:|Windows fatal exception:|Qt fatal:|"
                r"^[\w.]+(?:Error|Exception):|Необработанная ошибка|Обычный выход|Начат выход|build=", row)]
            sections.append({"log": filename, "frames": frames[-128:], "evidence": reasons[-24:]})
    return {"schema": 1, "build_id": index.get("build_id", ""), "frozen": bool(getattr(sys, "frozen", False)),
            "python": platform.python_version(), "machine": platform.machine(),
            "note": "Кадры показывают место выполнения, не доказывают первопричину. "
                    "Принудительное завершение/потеря питания могут не оставить стек.",
            "logs": sections}
