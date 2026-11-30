"""Карта собственных исходников сборки: стеки сопоставляются без открытия записанных путей."""
import ast
import hashlib
import json
import ntpath
import re
import sys
from functools import lru_cache
from pathlib import Path

INDEX = Path(__file__).with_name("source-index.json")
ROOT = Path(__file__).resolve().parent.parent
MAX_INDEX = 8 * 2**20


def build(root, paths):
    """Вызывается сборщиком только для модулей Analysis, не собирает локальные данные."""
    root = Path(root).resolve()
    modules = {}
    for raw in paths:
        if not raw:
            continue
        path = Path(raw).resolve()
        if not path.is_relative_to(root) or path.suffix != ".py" or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        data = path.read_bytes()
        symbols = []
        try:
            tree = ast.parse(data)
            def visit(node, prefix="", symbols=symbols):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        name = prefix + child.name
                        symbols.append([child.lineno, child.end_lineno, name])
                        visit(child, name + ".")
                    else:
                        visit(child, prefix)
            visit(tree)
        except (SyntaxError, ValueError):
            pass
        modules[relative] = {"sha256": hashlib.sha256(data).hexdigest(), "symbols": symbols}
    body = json.dumps(modules, sort_keys=True, ensure_ascii=True).encode()
    return {"schema": 1, "build_id": hashlib.sha256(body).hexdigest(), "modules": modules}


def load():
    return _load(str(ROOT), str(INDEX), bool(getattr(sys, "frozen", False)))


@lru_cache(maxsize=4)
def _load(root_path, index_path, frozen):
    root = Path(root_path)
    if not frozen:
        # Только заранее выбранные собственные файлы; имя из crash.log сюда не попадает.
        paths = list(root.glob("*.py"))
        for name in ("diag", "service", "ui", "mainwindow", "scanner", "processmanager",
                     "networkmonitor", "vpn", "recovery", "toolbox", "usbguard", "autoruns", "analyzer"):
            paths.extend((root / name).rglob("*.py"))
        return build(root, paths)
    try:
        with Path(index_path).open("rb") as stream:
            raw = stream.read(MAX_INDEX + 1)
        if len(raw) > MAX_INDEX:
            return {}
        value = json.loads(raw)
        if value.get("schema") == 1 and isinstance(value.get("modules"), dict):
            return value
    except (OSError, ValueError, TypeError):
        pass
    return {}


def resolve(name, line, index):
    """Только лексика: никакого resolve/stat/open для недоверенного пути кадра."""
    if not isinstance(name, str) or name.startswith(("\\\\", "//", "<")):
        return None
    name = name.replace("\\", "/")
    if any(part in ("..", ".") for part in name.split("/")) or ":" in name[2:]:
        return None
    modules = index.get("modules", {})
    # В frozen co_filename бывает относительным либо внутри _MEIPASS.
    # Для старых абсолютных путей допускается только однозначный собственный суффикс.
    matches = [key for key in modules if name == key or name.lower().endswith("/" + key.lower())]
    if not matches:
        return None
    longest = max(len(key) for key in matches)
    matches = [key for key in matches if len(key) == longest]
    if len(matches) != 1:
        return None
    key = matches[0]
    value = modules[key]
    digest = value.get("sha256", "")
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        return None
    symbols = [s for s in value.get("symbols", []) if s[0] <= line <= s[1]]
    symbol = min(symbols, key=lambda s: s[1] - s[0])[2] if symbols else "<module>"
    return {"module": key, "line": line, "function": symbol, "sha256": digest,
            "match": "source_index_suffix", "filename": ntpath.basename(key)}


def frames(text, index):
    """Старый стек нельзя выдавать за точное соответствие исходникам новой сборки."""
    build_id = ""
    for row in text.splitlines():
        if "--- запуск" in row:
            build_id = ""
        marker = re.search(r"\bbuild=([a-f0-9]{64})\b", row)
        if marker:
            build_id = marker[1]
        match = re.search(r'File "([^"\r\n]+)", line (\d+)(?:, in (.*))?', row)
        if not match:
            yield row, None
            continue
        name, number, function = match.groups()
        line = min(int(number[:9]), 2**31 - 1)
        own = resolve(name, line, index)
        if own:
            own["build_id"] = build_id
            if not build_id or build_id != index.get("build_id"):
                own["index_sha256"] = own["sha256"]
                own["sha256"] = ""
                own["match"] = "unverified_build"
        yield row, own or {"module": "external_or_unknown", "line": line, "sha256": "",
                          "function": (function or "")[:256], "match": "unresolved",
                          "build_id": build_id}
