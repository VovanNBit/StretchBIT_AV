"""Читается только сборщиком. В EXE идёт белый список публичных параметров."""
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

FIELDS = {"reports_url", "repository", "feeds_repository", "feeds_public_key",
          "publisher", "support_url", "project_note"}
DOCUMENTS = ("EULA.txt", "PRIVACY.txt")


@dataclass(frozen=True)
class Distribution:
    settings: dict
    documents: dict

    def write_hook(self, path: Path) -> None:
        # Параметры попадают внутрь EXE. Запущенная программа никогда не читает
        # пользовательские JSON, переменные окружения или соседние каталоги для выбора сервера.
        path.write_text(f"import sys\nsys._stretchbit_distribution = {self.settings!r}\n", encoding="utf-8")

    def install_documents(self, app: Path) -> None:
        if self.documents:
            (app / "docs").mkdir(exist_ok=True)
            for name, data in self.documents.items():
                (app / "docs" / name).write_bytes(data)


def load(root: Path, *, local: bool = False) -> Distribution:
    private = root / "myav-private"
    path = private / "distribution.json"
    if not private.exists():
        return Distribution({}, {})
    if not path.is_file():
        raise ValueError("Нет myav-private/distribution.json. Скопируйте distribution.json из docs/templates/.")
    cfg = json.loads(path.read_text(encoding="utf-8-sig"))
    restrict_self = cfg.pop("restrict_self_decompile", False) if isinstance(cfg, dict) else False
    if not isinstance(restrict_self, bool):
        raise ValueError("Для restrict_self_decompile укажите true или false.")
    if not isinstance(cfg, dict) or set(cfg) - FIELDS or any(
            not isinstance(v, str) or len(v) > 512 or (v != "" and not v.isprintable()) for v in cfg.values()):
        raise ValueError("Неверные поля distribution.json. Не добавляйте секреты.")
    for name in ("repository", "feeds_repository"):
        repo = cfg.get(name, "")
        if repo and not re.fullmatch(r"https://github\.com/[a-zA-Z0-9-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", repo):
            raise ValueError(f"{name}: нужен адрес https://github.com/owner/repository")
    key = cfg.get("feeds_public_key", "")
    if bool(cfg.get("feeds_repository")) != bool(key) or key and not re.fullmatch(r"[a-fA-F0-9]{64}", key):
        raise ValueError("Для зеркала нужны feeds_repository и публичный ключ Ed25519 в hex.")
    support = cfg.get("support_url", "")
    if support and not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?:/[^\s]*)?", support):
        raise ValueError("Неверный адрес поддержки автора")
    if local:
        cfg.pop("reports_url", None)
    url = cfg.get("reports_url", "")
    if url:
        if not re.fullmatch(r"https://[a-z0-9.-]{3,253}/api/v1/reports/", url):
            raise ValueError("Нужен адрес https://домен/api/v1/reports/ без параметров и ключей.")
        host = urlsplit(url).hostname
        if not host or "." not in host or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
            raise ValueError("Неверный домен получателя")
    folder = private if url else private / "local"
    docs = {}
    if url or any((folder / name).exists() for name in DOCUMENTS):
        for name in DOCUMENTS:
            data = (folder / name).read_bytes()
            text = data.decode("utf-8-sig")
            if "[[" in text and "]]" in text:
                raise ValueError(f"{name}: заполните поля шаблона в двойных квадратных скобках")
            if not text.strip() or (url and url not in text):
                raise ValueError(f"{name}: нужен непустой документ с актуальным адресом получателя")
            docs[name] = data
    return Distribution({**cfg, "custom_legal": bool(docs), "restrict_self_decompile": restrict_self}, docs)
