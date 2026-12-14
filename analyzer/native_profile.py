"""Версионированный стандартный анализ: без дополнительных аналитических уточнений."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class BaselineProfile:
    id: str = "rizin-standard-v1"
    full_analysis_limit: int = 16 * 1024 * 1024
    max_functions: int = 20000
    settings: tuple[str, ...] = (
        "scr.color=0", "scr.interactive=false", "bin.relocs.apply=true",
        "pdb.autoload=0",
    )
    plugin_settings: tuple[str, ...] = ("ghidra.verbose=true",)

    def analysis_command(self, size: int) -> str:
        return "aaa" if size <= self.full_analysis_limit else "aa"

    def manifest(self) -> dict:
        return asdict(self)


BASELINE = BaselineProfile()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def content_id(value: object) -> str:
    """Идентификатор содержимого, не зависящий от порядка ключей JSON."""
    data = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def fingerprint_tree(root: Path) -> dict:
    """Включая DLL, SLEIGH, базы типов и сигнатуры, а не только rizin.exe."""
    files = {path.relative_to(root).as_posix(): sha256_file(path)
             for path in sorted(root.rglob("*")) if path.is_file()}
    if not files:
        raise FileNotFoundError(f"Пустой комплект инструментов: {root}")
    return {"sha256": content_id(files), "files": files}
