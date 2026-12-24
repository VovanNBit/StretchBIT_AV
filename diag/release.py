"""Подписанный состав поставки. Сервер получает только краткий паспорт выпуска."""
import hashlib
import json
from pathlib import Path
import re
import sys

import appinfo
import deployment
from diag import edition
import ed25519

FILE = "app/release.json"
EXE = "StretchBIT.exe"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def statement(url: str, version: str, channel: str, files: dict) -> str:
    if not url or channel not in ("release", "test") or not re.fullmatch(
            r"\d{1,8}(?:\.\d{1,8}){1,3}(?:-(?:rc|alpha|beta)\.\d{1,6})?", version, flags=re.ASCII):
        raise ValueError("Некорректный выпуск")
    if not {"app/edition.txt", EXE} <= files.keys():
        raise ValueError("Неполная поставка")
    index = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("ascii")
    return "\n".join(("StretchBIT release v2", digest(url.encode()), version, channel, files[EXE], digest(index)))


def verify(root: Path, url: str, version: str, channel: str, public: str, stopped) -> dict:
    path = root / FILE
    if path.is_symlink() or not path.is_file() or path.stat().st_size > deployment.MAX_MANIFEST:
        raise ValueError("Некорректный паспорт выпуска")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise ValueError("Нет списка файлов")
    files = data["files"]
    message = statement(url, version, channel, files)
    signature = data["signature"]
    if not ed25519.verify(bytes.fromhex(public), message.encode(), bytes.fromhex(signature)):
        raise ValueError("Подпись выпуска не подтверждена")
    # Сначала проверяем подпись списка. Не читаем пути из неподписанного файла.
    for name, expected in files.items():
        file = root / deployment.relative_file(name)
        if file.resolve(strict=True) != file or not file.is_file():
            raise ValueError("Недопустимый путь поставки")
        sha = hashlib.sha256()
        with file.open("rb") as stream:
            while chunk := stream.read(256 * 1024):
                if stopped():
                    raise InterruptedError
                sha.update(chunk)
        if sha.hexdigest() != expected:
            raise ValueError("Состав поставки изменился")
    return {"release": message, "signature": signature, "id": digest(message.encode())}


def current(stopped) -> dict:
    if not getattr(sys, "frozen", False) or Path(sys.executable).name.casefold() != EXE.casefold():
        raise ValueError("Для отправки нужна подписанная сборка")
    return verify(deployment.package_root(), appinfo.REPORTS_URL, appinfo.VERSION, edition.edition(),
                  appinfo.REPORTS_PUBLIC_KEY, stopped)
