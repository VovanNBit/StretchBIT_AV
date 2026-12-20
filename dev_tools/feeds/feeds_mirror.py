"""Зеркало баз abuse.ch для программы (запускает GitHub Actions: .github/workflows/feeds-mirror.yml).

Зачем: MalwareBazaar, ThreatFox и URLhaus отдают выгрузки только по ключу abuse.ch (Auth-Key), а
ключ в программе перехватывается из заголовка — у пользователей его нет. Feodo Tracker из РФ без
VPN не открывается. Задание раз в сутки скачивает эти источники с ключом из GitHub Secrets и
выкладывает ответы КАК ЕСТЬ (сжатыми gzip) в ветку «feeds» репозитория (не в выпуски); программа
(updater.py) качает их с raw.githubusercontent.com без ключа и разбирает тем же кодом, что и прямые ответы.

    python dev_tools/feeds/feeds_mirror.py <папка>     ключ — переменная окружения ABUSECH_AUTH_KEY

В папке: <вид>-<метка>.<расш>.gz (новое имя на каждый запуск: клиент, прочитавший прежний
manifest.json, не получит половину нового файла), manifest.json (последним: имена, SHA-256,
время) и SHA256SUMS. Ключ не печатается и не попадает в файлы: в ошибках — только тип.
Скрипт самостоятельный (без модулей проекта): его можно положить и в отдельный репозиторий.
"""
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

# подпись обязательна; модуль из корня репозитория
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import ed25519  # noqa: E402

MANIFEST_VERSION = 1
MAX_DOWNLOAD = 512 * 2**20
MB_RECENT = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_DAYS = 7
URLHAUS_ONLINE = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/online.csv"
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
SSLBL_IPS = "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt"
SSLBL_JA3 = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"


def _download(url: str, data: bytes | None = None, headers: dict | None = None,
              timeout: int = 300) -> bytes:
    req = urllib.request.Request(url, data=data,
                                 headers={"User-Agent": "StretchBIT-feeds-mirror/1.0",
                                          **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_DOWNLOAD + 1)
        if len(raw) > MAX_DOWNLOAD:
            raise ValueError("ответ источника больше допустимого")
        return raw


def _expect(marker: str):
    """Проверка ответа: пришла нужная выгрузка, а не страница ошибки."""
    def check(raw: bytes) -> None:
        if marker.encode() not in raw[:4096]:
            raise ValueError("неожиданный ответ сервера")
    return check


def _mb_check(raw: bytes) -> None:
    """Выгрузка MalwareBazaar: заголовок с названием или хотя бы строки с SHA-256 (точный
    вид заголовка у выгрузки может меняться)."""
    head = raw[:4096]
    if b"MalwareBazaar" not in head and not re.search(rb"\b[0-9a-f]{64}\b", head):
        raise ValueError("неожиданный ответ сервера")


def _threatfox_check(raw: bytes) -> None:
    if json.loads(raw).get("query_status") != "ok":
        raise ValueError("ThreatFox ответил не ok")


# вид -> (расширение, нужен ли ключ, загрузка(ключ), проверка ответа)
SOURCES = {
    "malwarebazaar": ("csv", True, lambda key: _download(MB_RECENT.format(key=key)),
                      _mb_check),
    "threatfox": ("json", True, lambda key: _download(
        THREATFOX_API, data=json.dumps({"query": "get_iocs", "days": THREATFOX_DAYS}).encode(),
        headers={"Auth-Key": key}), _threatfox_check),
    "urlhaus": ("csv", True, lambda key: _download(URLHAUS_ONLINE.format(key=key)),
                _expect("URLhaus")),
    "feodo": ("txt", False, lambda key: _download(FEODO), _expect("Feodo Tracker")),
    "sslbl": ("txt", False, lambda key: _download(SSLBL_IPS), _expect("SSLBL")),
    "ja3": ("csv", False, lambda key: _download(SSLBL_JA3), _expect("ja3_md5")),
}

# VirusShare: списки MD5 (по 131 072 хэша в файле). У конечных пользователей virusshare.com
# отдаёт ответы очень медленно (таймауты в updater.py), поэтому зеркалим и их. Списки статичны:
# прежние файлы переиспользуются, качаются только новые номера.
VIRUSSHARE_URL = "https://virusshare.com/hashfiles/VirusShare_{n:05d}.md5"
VIRUSSHARE_FILES = 50       # сколько последних списков держать
VIRUSSHARE_FIRST_GUESS = 505
VIRUSSHARE_PROBES = 12      # HEAD-запросов на поиск последнего номера
VIRUSSHARE_SPAN = 64        # дальше этого от подсказки номер не ищем
VIRUSSHARE_TIMEOUT = 120    # с: virusshare.com медленный


def _previous_file(previous: Path | None, info: dict) -> bytes | None:
    """Прежний файл только с безопасным именем и совпавшим хэшем доверенного manifest."""
    name = str(info.get("name", ""))
    if previous is None or not re.fullmatch(r"[a-z0-9_-]+-\d{12}\.[a-z0-9]+\.gz", name):
        return None
    path = previous / name
    try:
        if path.is_symlink() or path.stat().st_size > MAX_DOWNLOAD:
            return None
        packed = path.read_bytes()
    except OSError:
        return None
    return packed if hashlib.sha256(packed).hexdigest() == info.get("sha256") else None


def _virusshare_exists(n: int) -> bool:
    req = urllib.request.Request(VIRUSSHARE_URL.format(n=n), method="HEAD",
                                 headers={"User-Agent": "StretchBIT-feeds-mirror/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=VIRUSSHARE_TIMEOUT):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


def _virusshare_last(hint: int) -> int | None:
    """Номер последнего списка: от подсказки вверх удвоением и двоичным поиском."""
    used = [0]

    def exists(n: int) -> bool:
        used[0] += 1
        return _virusshare_exists(n)

    def left() -> bool:
        return used[0] < VIRUSSHARE_PROBES

    n = max(0, hint)
    found = exists(n)
    down = 0
    while not found and n > 0 and down < VIRUSSHARE_SPAN and left():
        n -= 1
        down += 1
        found = exists(n)
    if not found:
        return None
    step = 1
    hi = None
    while left() and step <= VIRUSSHARE_SPAN:
        if not exists(n + step):
            hi = n + step
            break
        n += step
        step *= 2
    if hi is None:
        hi = n + step
    while hi - n > 1 and left():
        mid = (n + hi) // 2
        if exists(mid):
            n = mid
        else:
            hi = mid
    return n


def _mirror_virusshare(out: Path, previous: Path | None, prev_files: dict, stamp: str,
                       errors: dict) -> dict:
    """VirusShare в manifest: {virusshare_NNNNN: {name, sha256, size}}. Прежние файлы (списки
    статичны) переносятся как есть, докачиваются только новые."""
    result = {}
    prev = {}
    for key, info in prev_files.items():
        m = re.match(r"virusshare_(\d+)", key)
        if not m:
            continue
        name = str(info.get("name", ""))
        packed = _previous_file(previous, info)
        if packed is not None:
            (out / name).write_bytes(packed)
            prev[int(m.group(1))] = info
    hint = max(prev) if prev else VIRUSSHARE_FIRST_GUESS
    try:
        last = _virusshare_last(hint)
    except Exception as e:  # noqa: BLE001 — сайт может быть недоступен
        errors["virusshare"] = type(e).__name__
        return {f"virusshare_{n:05d}": info for n, info in prev.items()}
    if last is None:
        errors["virusshare"] = "последний список не найден"
        return {f"virusshare_{n:05d}": info for n, info in prev.items()}
    for n in range(last, max(-1, last - VIRUSSHARE_FILES), -1):
        key = f"virusshare_{n:05d}"
        if n in prev:
            result[key] = prev[n]
            continue
        try:
            raw = _download(VIRUSSHARE_URL.format(n=n), timeout=VIRUSSHARE_TIMEOUT)
        except Exception as e:  # noqa: BLE001
            errors[key] = type(e).__name__
            continue
        packed = gzip.compress(raw, compresslevel=9, mtime=0)
        name = f"{key}-{stamp}.md5.gz"
        (out / name).write_bytes(packed)
        result[key] = {"name": name, "sha256": hashlib.sha256(packed).hexdigest(),
                       "size": len(raw)}
    return result


def build(out: Path, key: str, sources: dict | None = None, now: float | None = None,
          previous: Path | None = None) -> dict:
    """Скачать источники в папку out, вернуть manifest. Сбой одного источника - в errors
    (только тип ошибки: в адресе MalwareBazaar и URLhaus ключ). Если источник не скачался, а
    в папке previous есть его прежний файл - он остаётся (устаревший лучше, чем ничего)."""
    sources = SOURCES if sources is None else sources
    sign_key = os.environ.get("FEEDS_SIGN_KEY", "").strip()
    if not sign_key:
        raise ValueError("не настроен FEEDS_SIGN_KEY: неподписанные базы не публикуются")
    secret = bytes.fromhex(sign_key)
    public = ed25519.public_key(secret)  # проверяет длину до скачивания и записи
    now = time.time() if now is None else now
    stamp = time.strftime("%Y%m%d%H%M", time.gmtime(now))
    out.mkdir(parents=True, exist_ok=True)
    prev_files = {}
    if previous is not None:
        try:
            prev_manifest = json.loads((previous / "manifest.json").read_text(encoding="utf-8"))
            if not isinstance(prev_manifest, dict):
                raise ValueError("неверный прежний манифест")
            signature = bytes.fromhex(prev_manifest.get("signature", ""))
            if ed25519.verify(public, ed25519.signable(prev_manifest), signature):
                prev_files = prev_manifest.get("files", {})
        except (OSError, ValueError):
            prev_files = {}
    manifest = {"version": MANIFEST_VERSION, "generated": int(now), "files": {}, "errors": {}}
    for kind, (ext, needs_key, fetch, check) in sources.items():
        if needs_key and not key:
            manifest["errors"][kind] = "нет ключа ABUSECH_AUTH_KEY"
            continue
        try:
            raw = fetch(key)
            check(raw)
        except Exception as e:  # noqa: BLE001 — любой сбой источника: пробуем прежний файл
            prev = prev_files.get(kind) or {}
            prev_name = str(prev.get("name", ""))
            packed = _previous_file(previous, prev)
            if packed is not None:
                (out / prev_name).write_bytes(packed)
                manifest["files"][kind] = dict(prev)
                manifest["errors"][kind] = f"{type(e).__name__} (взят прежний)"
            else:
                manifest["errors"][kind] = type(e).__name__
            continue
        if key and key.encode() in raw:  # на всякий случай: ключ не выкладываем ни в каком виде
            manifest["errors"][kind] = "в ответе ключ"
            continue
        packed = gzip.compress(raw, compresslevel=9, mtime=0)
        name = f"{kind}-{stamp}.{ext}.gz"
        (out / name).write_bytes(packed)
        manifest["files"][kind] = {"name": name, "sha256": hashlib.sha256(packed).hexdigest(),
                                   "size": len(raw)}
    manifest["files"].update(_mirror_virusshare(out, previous, prev_files, stamp,
                                                manifest["errors"]))
    sums = "".join(f"{v['sha256']}  {v['name']}\n" for v in manifest["files"].values())
    (out / "SHA256SUMS").write_text(sums, encoding="utf-8")
    manifest["signature"] = ed25519.sign(secret, ed25519.signable(manifest)).hex()
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1),
                                       encoding="utf-8")
    return manifest


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    previous = Path(argv[2]) if len(argv) > 2 else None
    manifest = build(Path(argv[1]), key, previous=previous)
    for kind, info in manifest["files"].items():
        print(f"{kind}: {info['name']}, {info['size']} байт")
    for kind, error in manifest["errors"].items():
        print(f"{kind}: НЕ скачано — {error}")
    return 0 if manifest["files"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
