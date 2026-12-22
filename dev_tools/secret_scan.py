"""Проверка собственных артефактов сборки без запуска и вывода их содержимого."""
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import re
import tempfile
import zipfile


class UnsafePackage(SystemExit):
    """Отказ до публикации. Сообщение не содержит значения и фрагмента файла."""


_BLOCK = 256 * 1024
_PRIVATE = {".abusech_key", ".db_credentials", "myav-private", "distribution.json", "report-signing.bin",
            "hosting-access.txt", "hosting-panel.html", "instance.token", "id_rsa", "id_ed25519",
            ".env", ".netrc", ".git-credentials"}
# TLS-библиотеки содержат заголовки PEM как константы парсера. Ищем также тело ключа.
_PEM = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s{1,16}[A-Za-z0-9+/]{24}")
_ASSIGN = re.compile(
    rb"""(?i)(?:ABUSECH_AUTH_KEY|FEEDS_SIGN_KEY|SBIT_SIGN_PASSWORD|DB_PASS|GITHUB_TOKEN|GH_TOKEN|"""
    rb"""API[_-]KEY|ACCESS_TOKEN|X-STRETCHBIT-KEY)"""
    rb"""["']?\s{0,16}[:=]\s{0,16}["']?[a-z0-9_+./@!#$%&=-]{8,}""")
_TOKEN = re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{70,})")
_FIELDS = (b"_key", b"-key", b"_token", b"_password", b"db_pass")
_WIDE_MARKERS = tuple(s.decode().encode("utf-16le") for s in (*_FIELDS, b"private key-----", b"gh"))


class Scanner:
    def __init__(self, root: Path):
        values = {os.environ.get(name, "") for name in
                  ("ABUSECH_AUTH_KEY", "FEEDS_SIGN_KEY", "SBIT_SIGN_PASSWORD", "GITHUB_TOKEN", "GH_TOKEN")}
        try:
            with (root / "signatures" / ".abusech_key").open(encoding="utf-8-sig") as f:
                key = f.read(4097)
                if len(key) > 4096:
                    raise UnsafePackage("Неверный размер локального ключа.")
                values.add(key.strip())
        except FileNotFoundError:
            pass
        except (OSError, UnicodeError):
            raise UnsafePackage("Не удалось прочитать локальный ключ для проверки сборки.") from None
        self.patterns = set()
        for value in (values | {v.strip() for v in values}) - {""}:
            raw = value.encode()
            if len(raw) > 4096:
                raise UnsafePackage("Слишком длинное значение секрета для проверки сборки.")
            self.patterns.update((raw, value.encode("utf-16le"), base64.b64encode(raw),
                                  base64.urlsafe_b64encode(raw).rstrip(b"=")))
            if re.fullmatch("[0-9a-fA-F]{64}", value):
                self.patterns.update((bytes.fromhex(value), raw.lower(), raw.upper()))
        self.overlap = max(512, max(map(len, self.patterns), default=0))

    def protect_signer(self, key: bytes):
        for value in (key.hex(), key.hex().upper(), base64.b64encode(key).decode(),
                      base64.urlsafe_b64encode(key).decode().rstrip("=")):
            self.patterns.update((value.encode(), value.encode("utf-16le")))
        self.patterns.add(key)

    @contextmanager
    def checking(self, label):
        try:
            yield
        except UnsafePackage:
            raise
        except Exception:
            # Ошибки сторонних распаковщиков могут содержать данные из пакета.
            raise UnsafePackage(f"Не удалось проверить данные в {label}. Сборка остановлена.") from None

    def check_bytes(self, data: bytes, label: str):
        if any(pattern in data for pattern in self.patterns):
            raise UnsafePackage(f"Сборка остановлена. В {label} обнаружен локальный секрет.")
        lower = data.lower()
        if b"\0" in data and any(s in lower for s in _WIDE_MARKERS):
            # Строковые ресурсы Windows могут содержать ASCII-реквизиты в UTF-16.
            data = data.replace(b"\0", b"")
            lower = data.lower()
        if (b"PRIVATE KEY-----" in data and _PEM.search(data)
                or b"gh" in data and _TOKEN.search(data)
                or any(s in lower for s in _FIELDS) and _ASSIGN.search(data)):
            raise UnsafePackage(f"Сборка остановлена. В {label} обнаружены учётные данные.")

    def _name(self, name):
        self.check_bytes(name.encode(), "имени файла")
        for part in name.lower().replace("\\", "/").split("/"):
            if (part in _PRIVATE or part.startswith((".env.", "diagnostics-release-", "diagnostics-test-"))
                    or part.endswith((".pfx", ".p12", ".key"))):
                raise UnsafePackage("Сборка остановлена. В пакет попал закрытый файл.")

    def _stream(self, stream, label, *, copy_to=None):
        tail = b""
        while chunk := stream.read(_BLOCK):
            data = tail + chunk
            self.check_bytes(data, label)
            if copy_to is not None:
                copy_to.write(chunk)
            tail = data[-self.overlap:]

    def _pyinstaller(self, path):
        from PyInstaller.archive.readers import CArchiveReader

        archive = CArchiveReader(str(path))
        if not any(name.lower().endswith(".pyz") for name in archive.toc):
            raise UnsafePackage("В EXE отсутствует архив модулей PyInstaller.")
        for name in archive.toc:
            self._name(name)
            if name.lower().endswith(".pyz"):
                modules = archive.open_embedded_archive(name)
                for module in modules.toc:
                    self.check_bytes(modules.extract(module, raw=True) or b"", "модуле PYZ")
            else:
                self.check_bytes(archive.extract(name) or b"", "ресурсе PyInstaller")

    def _zip(self, file, depth=0):
        if depth > 3:
            raise UnsafePackage("Слишком много уровней ZIP. Проверка остановлена.")
        with zipfile.ZipFile(file) as z:
            total = 0
            for item in z.infolist():
                self._name(item.filename)
                total += item.file_size
                if total > 4 * 1024**3 or item.flag_bits & 1:
                    raise UnsafePackage("Невозможно полностью проверить ZIP.")
                name = item.filename.replace("\\", "/").split("/")[-1].lower()
                if name.endswith(".zip") or name == "stretchbit.exe":
                    with tempfile.TemporaryDirectory(prefix="sbit-scan-") as folder:
                        # Имя из ZIP никогда не используется как путь для записи.
                        temp = Path(folder) / "payload"
                        with z.open(item) as source, temp.open("wb") as out:
                            self._stream(source, "файле ZIP", copy_to=out)
                        if name.endswith(".zip"):
                            self._zip(temp, depth + 1)
                        else:
                            self._pyinstaller(temp)
                else:
                    with z.open(item) as source:
                        self._stream(source, "файле ZIP")

    def file(self, path: Path, label="пакете"):
        with self.checking(label):
            self._name(path.name)
            if path.is_symlink() or not path.is_file():
                raise UnsafePackage("Сборка остановлена. Необычный тип файла.")
            with path.open("rb") as stream:
                self._stream(stream, label)
            if path.suffix.lower() == ".zip":
                self._zip(path)
            elif path.name.lower() == "stretchbit.exe":
                self._pyinstaller(path)

    def directory(self, folder: Path):
        with self.checking("каталоге сборки"):
            if folder.is_symlink() or folder.is_junction() or not folder.is_dir():
                raise UnsafePackage("Неверный каталог сборки.")
            for parent, dirs, files in folder.walk(on_error=self._walk_error):
                for name in dirs:
                    self._name(name)
                    if (parent / name).is_junction():
                        raise UnsafePackage("Сборка остановлена. В пакете найдено перенаправление.")
                for name in files:
                    self.file(parent / name, "каталоге сборки")

    @staticmethod
    def _walk_error(exc):
        raise exc
