"""Способ поставки — метаданные, а не разрешение на повышение прав."""
import hashlib
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

import appinfo
import ed25519

MODE_FILE = "install-mode.json"
MANIFEST = "app/archive-files.json"
_OLD_MANIFEST = "archive-files.json"
READY_FILE = "archive-ready.json"
PENDING_FILE = "archive-pending.json"
MAX_MANIFEST = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def package_root() -> Path:
    return Path(os.path.abspath(sys.executable)).parent


def installed_with_service(root: Path | None = None) -> bool:
    if root is None and not getattr(sys, "frozen", False):
        return False
    root = root or package_root()
    path = root / "app" / MODE_FILE
    try:
        if path.stat().st_size > 4096:
            return False
        data = json.loads(path.read_text(encoding="utf-8"))
        return isinstance(data, dict) and data.get("installed_with_service") is True
    except (OSError, ValueError):
        return False


def relative_file(name: str) -> Path:
    if not isinstance(name, str) or any(char in name for char in '\\:\0<>"|?*'):
        raise ValueError("Неверное имя файла поставки")
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError("Путь поставки должен быть относительным")
    reserved = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
                *(f"lpt{i}" for i in range(1, 10))}
    if any(part.endswith((".", " ")) or part.split(".", 1)[0].casefold() in reserved for part in path.parts):
        raise ValueError("Специальные имена Windows запрещены")
    return Path(*path.parts)


def manifest_message(data: dict) -> bytes:
    return b"StretchBIT archive v2\n" + ed25519.signable(data)


def _unique_fields(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Повторное поле в списке файлов архива")
    return result


def _metadata(raw: bytes, *, legacy: bool = False, previous: bool = False) -> dict:
    if len(raw) > MAX_MANIFEST:
        raise ValueError("Слишком большой список файлов архива")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Не удалось прочитать список файлов архива") from exc
    fields = {"format", "edition", "version", "files"}
    if not legacy:
        fields.add("signature")
        if isinstance(data, dict) and "setup" in data:
            if not isinstance(data["setup"], str) or not SHA256.fullmatch(data["setup"]):
                raise ValueError("Неверная подпись загрузчика")
            fields.add("setup")
    if not isinstance(data, dict) or set(data) != fields or type(data["format"]) is not int or \
            data["format"] != (1 if legacy else 2) or (not previous and data["version"] != appinfo.VERSION) or \
            data["edition"] not in ("release", "test") or not isinstance(data["files"], dict):
        raise ValueError("Неверные метаданные архивной сборки")
    if not 1 <= len(data["files"]) <= 100_000:
        raise ValueError("Неверное число файлов архива")
    seen = set()
    for name, digest in data["files"].items():
        relative_file(name)
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ValueError("Неверный SHA-256 файла поставки")
        key = name.casefold()
        if key in seen or key in (MANIFEST, _OLD_MANIFEST, READY_FILE) or (not legacy and key == "release.json"):
            raise ValueError("Повторное или служебное имя файла поставки")
        seen.add(key)
    if "StretchBIT.exe" not in data["files"] or f"app/{MODE_FILE}" not in data["files"]:
        raise ValueError("В архиве нет программы или метки поставки")
    return data


def parse_manifest(raw: bytes, public_key: str) -> dict:
    """Ключ передаёт сборщик или EXE. Внешние файлы не выбирают ключ проверки."""
    data = _metadata(raw)
    signature = data["signature"]
    if not isinstance(public_key, str) or not re.fullmatch(r"[0-9a-f]{64}", public_key) or \
            not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{128}", signature) or \
            not ed25519.verify(bytes.fromhex(public_key), manifest_message(data), bytes.fromhex(signature)):
        raise ValueError("Подпись списка файлов архива не подтверждена")
    if data["files"].get("app/edition.txt") != hashlib.sha256(data["edition"].encode("ascii")).hexdigest():
        raise ValueError("Редакция архива не совпадает с подписанным списком")
    return data


def _manifest_bytes(root: Path, name: str = MANIFEST) -> bytes:
    import programfiles
    with programfiles.locked_input(root / name, root) as (stream, _):
        return stream.read(MAX_MANIFEST + 1)


def read_manifest(root: Path) -> dict:
    return parse_manifest(_manifest_bytes(root), appinfo.ARCHIVE_PUBLIC_KEY)


def _unfinished_metadata(root: Path) -> dict:
    # Только для выбора отдельного -retry. Не доверяем файлам старой сборки
    # и не используем их для установки, очистки или проверки готовности.
    try:
        (root / MANIFEST).lstat()
    except FileNotFoundError:
        return _metadata(_manifest_bytes(root, _OLD_MANIFEST), legacy=True)
    return _metadata(_manifest_bytes(root))


def manifest_id(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def program_files() -> Path:
    from usercontext import known_folder
    return known_folder("6D809377-6AF0-444B-8957-A3773F02200E")


def archive_base(data: dict) -> Path:
    suffix = "-test" if data["edition"] == "test" else ""
    return program_files() / f"StretchBIT-archive{suffix}"


def archive_target(data: dict, source: Path | None = None) -> Path:
    pf = program_files()
    target = archive_base(data)
    source = source or package_root()
    if source.is_relative_to(pf) and ready(source):
        return source
    if os.path.normcase(os.path.abspath(source)) == os.path.normcase(os.path.abspath(target)):
        return target.with_name(target.name + "-protected")
    # Не перезаписываем старые файлы и служебные данные после сбоя первой
    # настройки. Повтор той же сборки по-прежнему использует прежний каталог.
    retry = target.with_name(target.name + "-retry")
    try:
        (target / READY_FILE).lstat()
    except FileNotFoundError:
        try:
            if not target.exists():
                if ready(retry) and manifest_id(read_manifest(retry)) == manifest_id(data):
                    return retry
            else:
                old = _unfinished_metadata(target)
                if (old["edition"] == data["edition"] and old.get("version") == data.get("version")
                        and manifest_id(old) != manifest_id(data) and source != retry):
                    return retry
        except (OSError, ValueError):
            pass
    except OSError:
        pass
    return target


def root_id(root: Path | None = None) -> str:
    root = root or package_root()
    return hashlib.sha256(os.path.normcase(os.path.abspath(root)).encode("utf-8")).hexdigest()[:16]


def task_name(root: Path | None = None) -> str:
    return "StretchBIT-Archive-" + root_id(root)


def pipe_name(root: Path | None = None) -> str:
    return r"\\.\pipe\sbit-archive-" + root_id(root)


def ready(root: Path | None = None, *, pending=False) -> bool:
    """Ready лишь выбирает режим: реальный запуск дополнительно проверяет ACL и SYSTEM."""
    root = root or package_root()
    try:
        path = root / READY_FILE
        if pending and not path.exists():
            path = root / PENDING_FILE
        if path.stat().st_size > 4096:
            return False
        value = json.loads(path.read_text(encoding="utf-8"))
        return value == {"format": 1, "manifest": manifest_id(read_manifest(root)),
                         "task": task_name(root)}
    except (OSError, ValueError):
        return False
