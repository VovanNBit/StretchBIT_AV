"""Ключ издателя для диагностики. Запуск из корня: python -m dev_tools.report_signing."""
import json
from pathlib import Path
import secrets

import appinfo
from dev_tools import distribution
from diag import release
import ed25519
from service.secretstore import crypt

KEY_FILE = "report-signing.bin"
TRUST_FILE = "release-trust.json"
_PURPOSE = b"StretchBIT offline report issuer v2"


def read_key(root: Path) -> bytes:
    blob = (root / "myav-private" / KEY_FILE).read_bytes()
    key = crypt(blob, False, purpose_name=_PURPOSE)
    if len(key) != 32:
        raise ValueError("Неверный ключ издателя")
    return key


def trust(key: bytes, url: str) -> dict:
    return {"issuer": ed25519.public_key(key).hex(), "audience": release.digest(url.encode())}


def provision(root: Path) -> Path:
    url = distribution.load(root).settings.get("reports_url")
    if not url:
        raise ValueError("В профиле нет получателя диагностики")
    folder = root / "myav-private"
    private = folder / KEY_FILE
    public = folder / TRUST_FILE
    if not private.exists():
        if public.exists():
            raise ValueError("Восстановите исходный ключ издателя")
        protected = crypt(secrets.token_bytes(32), True, purpose_name=_PURPOSE)
        with private.open("xb") as stream:
            stream.write(protected)
    policy = trust(read_key(root), url)
    if public.exists():
        if json.loads(public.read_bytes()) != policy:
            raise ValueError("Открытый ключ или получатель не совпадает. Проверьте профиль.")
    else:
        with public.open("x", encoding="ascii") as stream:
            json.dump(policy, stream)
    return public


def prepare(root: Path, settings: dict, scanner):
    url = settings["reports_url"]
    try:
        key = read_key(root)
        policy = trust(key, url)
        if json.loads((root / "myav-private" / TRUST_FILE).read_bytes()) != policy:
            raise ValueError
    except (OSError, ValueError):
        raise SystemExit("Проверьте ключ выпуска. Первичная настройка: python -m dev_tools.report_signing") from None
    scanner.protect_signer(key)
    settings["reports_public_key"] = policy["issuer"]

    def sign(files: dict, channel: str) -> bytes:
        # Установщик заменяет только маркер способа установки.
        immutable = {k: v for k, v in files.items() if k != "app/install-mode.json"}
        message = release.statement(url, appinfo.VERSION, channel, immutable).encode()
        signature = ed25519.sign(key, message)
        if not ed25519.verify(bytes.fromhex(policy["issuer"]), message, signature):
            raise ValueError("Не удалось проверить подпись выпуска")
        return json.dumps({"files": immutable, "signature": signature.hex()}, sort_keys=True).encode()

    return sign


if __name__ == "__main__":
    provision(Path(__file__).resolve().parents[1])
    print("Готово. На сервер переносите только myav-private/release-trust.json.")
