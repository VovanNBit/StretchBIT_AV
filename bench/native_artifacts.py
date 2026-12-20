"""Локальные native-артефакты: один SHA-256, JSON-ссылки и ZIP без распаковки."""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
import os
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import re
import tempfile
import zipfile

INDEX = ".native-artifacts.json"
LIMIT = 128 * 1024**2
BLOCK_SIZE = 64 * 1024
MODELS = {"model.json", "history-model.json", "semantic.json"}


@contextmanager
def _writing(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    lock = root / (INDEX + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        yield
    finally:
        os.close(fd)
        lock.unlink()


def _inside(root: Path, name: str) -> Path:
    rel = PurePosixPath(name)
    if not name or "\\" in name or ":" in name or rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe artifact path: {name}")
    path = root.joinpath(*rel.parts)
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Artifact outside root: {name}")
    return path


def _root(path: Path) -> Path | None:
    return next((p for p in path.absolute().parents if (p / INDEX).is_file()), None)


def _index(root: Path) -> dict:
    path = root / INDEX
    if not path.exists():
        return {"schema": "native-artifacts-v1", "paths": {}, "objects": {}}
    if path.stat().st_size > 16 * 1024**2:
        raise ValueError("Artifact index size limit")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "native-artifacts-v1":
        raise ValueError("Unknown artifact index")
    return data


def _commit(root: Path, data: dict):
    root.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".artifact-index-", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            json.dump(data, out, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            out.write("\n")
        os.replace(name, root / INDEX)
    finally:
        if Path(name).exists():
            Path(name).unlink()


def register_root(root: Path):
    if _root(root / "_probe") is None:
        with _writing(root):
            _commit(root, _index(root))


def _blocks(stream, maximum: int):
    """Читаем до EOF, проверяя границу одним дополнительным байтом."""
    if maximum < 0:
        raise ValueError("Artifact size limit")
    remaining = maximum
    while block := stream.read(min(BLOCK_SIZE, remaining + 1)):
        remaining -= len(block)
        if remaining < 0:
            raise ValueError("Artifact size limit")
        yield block


def _bounded(stream, maximum: int) -> bytes:
    data = BytesIO()
    for block in _blocks(stream, maximum):
        data.write(block)
    return data.getvalue()


def _hash_stream(stream, maximum: int, dest=None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    for block in _blocks(stream, maximum):
        digest.update(block)
        size += len(block)
        if dest is not None:
            dest.write(block)
    return digest.hexdigest(), size


def _verify_object(root: Path, digest: str, entry: dict, maximum: int, dest=None):
    """Проверка содержимого обязательна даже при запросе только SHA-256."""
    if (not re.fullmatch(r"[a-f0-9]{64}", digest) or type(entry["size"]) is not int
            or not 0 <= entry["size"] <= maximum):
        raise ValueError("Invalid/oversized artifact object")
    if "zip" in entry:
        archive = _inside(root, entry["zip"])
        with zipfile.ZipFile(archive) as z:
            matches = [i for i in z.infolist() if i.filename == digest]
            if len(matches) != 1 or matches[0].file_size != entry["size"]:
                raise ValueError("Missing/duplicate/oversized ZIP member")
            with z.open(matches[0]) as stream:
                actual, size = _hash_stream(stream, entry["size"], dest)  # ZipExtFile проверяет CRC.
    else:
        with _inside(root, entry["path"]).open("rb") as stream:
            actual, size = _hash_stream(stream, entry["size"], dest)
    if size != entry["size"] or actual != digest:
        raise ValueError("Artifact SHA-256/size mismatch")


def _object(root: Path, digest: str, entry: dict, maximum: int) -> bytes:
    data = BytesIO()
    _verify_object(root, digest, entry, maximum, data)
    return data.getvalue()


def _lookup(path: Path, maximum: int) -> tuple[Path, str, dict] | None:
    root = _root(path)
    if root is None:
        return None
    name = path.absolute().relative_to(root).as_posix()
    _inside(root, name)
    index = _index(root)
    digest = index["paths"].get(name)
    if digest is None:
        return None
    if path.is_file():
        with path.open("rb") as stream:
            physical, _ = _hash_stream(stream, maximum)
        if physical != digest:
            raise ValueError("Uncompressed artifact changed")
    return root, digest, index["objects"][digest]


def read_bytes(path: Path, *, maximum: int = LIMIT) -> bytes:
    maximum = min(maximum, LIMIT)
    obj = _lookup(path, maximum)
    if obj is not None:
        return _object(*obj, maximum)
    with path.open("rb") as stream:
        return _bounded(stream, maximum)


def _file_digest(path: Path, dest=None) -> tuple[str, int]:
    obj = _lookup(path, LIMIT)
    if obj is not None:
        root, digest, entry = obj
        _verify_object(root, digest, entry, LIMIT, dest)
        return digest, entry["size"]
    with path.open("rb") as stream:
        return _hash_stream(stream, LIMIT, dest)


def exists(path: Path) -> bool:
    root = _root(path)
    return path.is_file() or (root is not None and
                             path.absolute().relative_to(root).as_posix() in _index(root)["paths"])


def size(path: Path) -> int:
    root = _root(path)
    if root is not None:
        index = _index(root)
        digest = index["paths"].get(path.absolute().relative_to(root).as_posix())
        if digest is not None:
            return index["objects"][digest]["size"]
    return path.stat().st_size


def sha256_file(path: Path) -> str:
    return _file_digest(path)[0]


def write_bytes(path: Path, data: bytes):
    """Дедупликация вне core timers; сжатие выполняется отдельно после проверки."""
    root = _root(path)
    if root is None:
        register_root(path.parent)
        root = path.parent.absolute()
    with _writing(root):
        _write_bytes(root, path, data)


def _write_bytes(root: Path, path: Path, data: bytes):
    if len(data) > LIMIT:
        raise ValueError("Artifact size limit")
    name = path.absolute().relative_to(root).as_posix()
    _inside(root, name)
    digest = hashlib.sha256(data).hexdigest()
    index = _index(root)
    if name in index["paths"] and index["paths"][name] != digest:
        raise ValueError("Artifacts are immutable; use a new result directory")
    if path.is_file():
        if path.stat().st_size != len(data):
            raise FileExistsError("Refusing to overwrite an existing artifact")
        with path.open("rb") as stream:
            if _bounded(stream, len(data)) != data:
                raise FileExistsError("Refusing to overwrite an existing artifact")
    if digest in index["objects"]:
        if _object(root, digest, index["objects"][digest], LIMIT) != data:
            raise ValueError("Artifact content collision")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        index["objects"][digest] = {"size": len(data), "path": name}
    index["paths"][name] = digest
    _commit(root, index)


def _bulk(path: Path) -> bool:
    return path.name in MODELS or path.suffix in {".xml", ".stdout", ".stderr"} or (
        "snapshot" in path.stem and path.suffix in {".json", ".txt"})


def compact(root: Path, *, minimum: int = 64 * 1024) -> dict:
    """После тестирования: архив → CRC/SHA → resolver → unlink; summaries не трогаем."""
    root = root.absolute()
    register_root(root)
    owner = _root(root / "_probe")
    with _writing(owner):
        return _compact(root, owner, minimum)


def _compact(root: Path, owner: Path, minimum: int) -> dict:
    index = _index(owner)
    physical = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not _bulk(path) or path.stat().st_size < minimum:
            continue
        name = path.relative_to(owner).as_posix()
        _inside(owner, name)
        digest, length = _file_digest(path)
        index["paths"][name] = digest
        index["objects"].setdefault(digest, {"size": length, "path": name})
        physical.append((path, digest, length))
    pending = {h: e for h, e in index["objects"].items()
               if "zip" not in e and e["size"] >= minimum and
               any(p[1] == h for p in physical)}
    archive_bytes = 0
    if pending:
        batch = hashlib.sha256("".join(sorted(pending)).encode()).hexdigest()[:20]
        archive = owner / f"artifacts-{batch}.zip"
        fd, temp = tempfile.mkstemp(prefix=".artifact-", suffix=".zip", dir=owner)
        os.close(fd)
        try:
            with zipfile.ZipFile(temp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
                for digest, entry in sorted(pending.items()):
                    with z.open(digest, "w") as dest:
                        _verify_object(owner, digest, entry, LIMIT, dest)
            with zipfile.ZipFile(temp) as z:
                if z.testzip() is not None:
                    raise ValueError("ZIP CRC mismatch")
                for digest, entry in pending.items():
                    with z.open(digest) as stream:
                        actual, length = _hash_stream(stream, LIMIT)
                    if length != entry["size"] or actual != digest:
                        raise ValueError("ZIP SHA-256 mismatch")
            if archive.exists():
                raise FileExistsError(archive)
            os.replace(temp, archive)
            archive_bytes = archive.stat().st_size
        finally:
            if Path(temp).exists():
                Path(temp).unlink()
        for digest, entry in pending.items():
            index["objects"][digest] = {"size": entry["size"], "zip": archive.name}
    _commit(owner, index)
    removed = 0
    for path, digest, length in physical:
        if "zip" not in index["objects"][digest]:
            continue
        if sha256_file(path) != digest:
            raise ValueError("Resolver verification failed")
        with path.open("rb") as stream:
            if _hash_stream(stream, LIMIT)[0] != digest:
                raise ValueError("Raw artifact changed before deletion")
        path.unlink()
        removed += length
    return {"raw_files_removed": len(physical), "raw_bytes_removed": removed,
            "new_zip_bytes": archive_bytes, "logical_paths": len(index["paths"])}


def apply_retention(root: Path, plan: dict) -> dict:
    """Только явно подтверждённые A/B; уникальные файлы не удаляются."""
    root = root.absolute()
    with _writing(root):
        return _apply_retention(root, plan)


def _apply_retention(root: Path, plan: dict) -> dict:
    keepers = {g["keep"] for g in plan["model_duplicate_groups"]}
    names = [p for g in plan["model_duplicate_groups"] for p in g["candidates"]]
    if keepers.intersection(names) or len(names) != len(set(names)):
        raise ValueError("Invalid retention keeper map")
    if any(PurePosixPath(p).name not in MODELS for p in names):
        raise ValueError("Retention only permits model duplicates")
    index = _index(root)
    candidates = []
    for group in plan["model_duplicate_groups"]:
        digest, keeper = group["sha256"], group["keep"]
        # Эталон нужен также для точного побайтового сравнения кандидатов.
        buffer = BytesIO()
        actual, length = _file_digest(_inside(root, keeper), buffer)
        if actual != digest or length != group["bytes_each"]:
            raise ValueError("Keeper changed")
        raw = buffer.getvalue()
        index["objects"].setdefault(digest, {"size": length, "path": keeper})
        index["paths"][keeper] = digest
        for name in group["candidates"]:
            path = _inside(root, name)
            if read_bytes(path) != raw:
                raise ValueError(f"Candidate changed: {name}")
            index["paths"][name] = digest
            candidates.append((path, digest))
        del raw, buffer
    archive = plan["archive_candidate"]
    zip_path = _inside(root, archive["path"])
    with zip_path.open("rb") as stream:
        # Лимит отдельного объекта не распространяется на суммарный размер архива.
        actual, length = _hash_stream(stream, archive["bytes"])
        if actual != archive["sha256"] or length != archive["bytes"]:
            raise ValueError("Legacy ZIP changed")
    with zipfile.ZipFile(zip_path) as z:
        if z.testzip() is not None:
            raise ValueError("Legacy ZIP CRC failure")
        members = [i for i in z.infolist() if not i.is_dir()]
        if len(members) != archive["members"]:
            raise ValueError("Legacy ZIP member count changed")
        for member in members:
            with z.open(member) as stream:
                raw = _bounded(stream, LIMIT)
            if raw != read_bytes(_inside(root, member.filename)):
                raise ValueError("Unique legacy ZIP content")
    _commit(root, index)
    removed = 0
    for path, digest in candidates:
        actual, length = _file_digest(path)
        if actual != digest:
            raise ValueError("Resolver verification failed")
        with path.open("rb") as stream:
            if _hash_stream(stream, LIMIT)[0] != digest:
                raise ValueError("Candidate changed before deletion")
        removed += length
        path.unlink()
    zip_path.unlink()
    return {"duplicate_models_removed": len(candidates),
            "duplicate_bytes_removed": removed + archive["bytes"]}
