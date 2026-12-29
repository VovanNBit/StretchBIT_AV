"""Обновление баз: хэши вредоносных файлов, правила YARA, адреса серверов управления (C2).

Источники (все бесплатные):
- хэши: MalwareBazaar и ThreatFox (abuse.ch, нужен Auth-Key), VirusShare (списки MD5,
  по 131 072 хэша в файле, без ключа);
- правила YARA: signature-base (Neo23x0), ReversingLabs, Elastic, bartblaze;
- C2: Feodo Tracker, SSLBL, ThreatFox (abuse.ch), C2IntelFeeds.

Зеркало (14.11.2026): у пользователей ключа abuse.ch нет (в программе его перехватили бы из
заголовка), а Feodo из РФ без VPN не открывается. Поэтому MalwareBazaar, ThreatFox, URLhaus,
Feodo, SSLBL и JA3 сначала берутся из ветки «feeds» на GitHub (его раз в сутки собирает
GitHub Actions с ключом из Secrets: dev_tools/feeds/feeds_mirror.py, .github/workflows/feeds-mirror.yml) —
ответы источников как есть, разбор тот же. С ключом (signatures/.abusech_key,
ABUSECH_AUTH_KEY) — сначала напрямую, зеркало — запасной путь; без ключа источники с ключом —
только зеркало, остальные — напрямую, если зеркало недоступно.

Запуск вручную: python updater.py [all|hashes|rules|ips|domains]
"""
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import appinfo
import feedstate as fs

BASE_DIR = Path(__file__).resolve().parent
SIG_DIR = BASE_DIR / "signatures"


def can_update() -> bool:
    """Можно ли писать в папку баз. У установленной программы она закрыта от записи
    (installer.iss): без прав администратора базы не обновляются."""
    try:
        SIG_DIR.mkdir(parents=True, exist_ok=True)
        probe = SIG_DIR / f".probe-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False
FEEDS_DIR = SIG_DIR / "feeds"
NETFEEDS_DIR = SIG_DIR / "netfeeds"
DOMAINS_DIR = NETFEEDS_DIR / "domains"   # вредоносные домены: по одному на строку
JA3_DIR = NETFEEDS_DIR / "ja3"           # отпечатки TLS-клиентов: md5<TAB>описание
COMMUNITY_RULES_DIR = SIG_DIR / "rules" / "community"
KEY_FILE = SIG_DIR / ".abusech_key"

UPDATE_INTERVAL = 12 * 3600  # автообновление раз в 12 часов
RETRY_INTERVAL = 4 * 3600    # часть источников не ответила — докачать через столько
DOWNLOAD_TIMEOUT = 60        # с: таймаут сокета на одну загрузку (зависшее соединение)
SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
MD5_LINE_RE = re.compile(rb"^[0-9a-fA-F]{32}$")
MB_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/{name}"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_DAYS = 7          # больше API не отдаёт
C2_KEEP_DAYS = 30           # адрес C2 из ThreatFox хранится столько дней после последнего упоминания
VIRUSSHARE_URL = "https://virusshare.com/hashfiles/VirusShare_{n:05d}.md5"
VIRUSSHARE_FILES = 50       # сколько последних списков VirusShare держать (~6,5 млн MD5)
VIRUSSHARE_FIRST_GUESS = 505
VIRUSSHARE_PROBE_TIMEOUT = 15   # с: один HEAD-запрос при поиске последнего списка
VIRUSSHARE_PROBES = 10          # всего таких запросов за обновление (раньше — до 505)
VIRUSSHARE_SPAN = 64            # дальше этого от подсказки номер не ищем
VIRUSSHARE_BUDGET = 15 * 60     # с: весь шаг; не успели — остальное в следующий раз
RULE_SOURCES = {  # папка в community/ -> (архив, часть пути внутри архива)
    "signature-base": ("https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip",
                       "/yara/"),
    "reversinglabs": ("https://github.com/reversinglabs/reversinglabs-yara-rules/archive/"
                      "refs/heads/develop.zip", "/yara/"),
    "elastic": ("https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip",
                "/yara/rules/"),
    "bartblaze": ("https://github.com/bartblaze/Yara-rules/archive/refs/heads/master.zip",
                  "/rules/"),
}
# вид в зеркале у списков C2 (C2IntelFeeds — на GitHub и так)
C2_MIRROR = {"feodo.txt": "feodo", "sslbl.txt": "sslbl"}
C2_TEXT_FEEDS = {  # файл в netfeeds/ -> (адрес, строка, по которой узнаём нужный ответ)
    "feodo.txt": ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Feodo Tracker"),
    "sslbl.txt": ("https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "SSLBL"),
    "c2intel.txt": ("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/"
                    "IPC2s-30day.csv", "#ip,ioc"),
}

# URLhaus: ссылки, которые сейчас раздают вредоносы (выгрузка только по ключу abuse.ch)
URLHAUS_EXPORT = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/online.csv"
SSLBL_JA3 = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")

# зеркало: ветка «feeds» репозитория программы (dev_tools/feeds/feeds_mirror.py; в выпусках его нет —
# пользователю в «Releases» оно не нужно)
MIRROR_BRANCH = "feeds"
MIRROR_MAX_AGE = 3 * 86400      # старше — задание зеркала сломано: не берём, идём напрямую
MIRROR_MAX_SIZE = 512 * 2**20   # распакованный файл зеркала — не больше (защита от gzip-бомбы)
MIRROR_MANIFEST_VERSION = 1
FEEDS_PUBLIC_KEY = appinfo.FEEDS_PUBLIC_KEY


# ---------- общее ----------
MAX_DOWNLOAD = 512 * 2**20   # байт: больше из одного ответа не читаем (архивы правил, URLhaus)


_issues = ContextVar("feed_issues", default=None)


@contextmanager
def collect_issues():
    """Названия недоступных источников одного обновления. Без URL, ключей и путей."""
    issues = []
    token = _issues.set(issues)
    try:
        yield issues
    finally:
        _issues.reset(token)


def _missing(name):
    issues = _issues.get()
    if issues is not None and name not in issues:
        issues.append(name)


def _retry_read(read):
    """Один повтор при обрыве связи или временной ошибке сервера."""
    try:
        return read()
    except urllib.error.HTTPError as error:
        if error.code not in (408, 500, 502, 503, 504) or (error.headers or {}).get("Retry-After"):
            raise
    except urllib.error.URLError as error:
        if not isinstance(error.reason, (ConnectionError, TimeoutError)):
            raise
    except (ConnectionError, TimeoutError):
        pass
    return read()


def _read_limited(resp, limit: int) -> bytes:
    """Тело ответа целиком, но не больше limit байт. Без этого «бесконечный» ответ или
    ошибочная страница вместо файла занимала память, пока хватает соединения (21.11.2026)."""
    declared = resp.headers.get("Content-Length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise ValueError(f"ответ больше {limit // 2**20} МБ")
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"ответ больше {limit // 2**20} МБ")
    if declared and declared.isdigit() and len(raw) < int(declared):
        error = ConnectionError("неполный ответ сервера")
        error.received, error.expected = len(raw), int(declared)
        raise error
    return raw


def _download(url: str, timeout: int = DOWNLOAD_TIMEOUT, data: bytes | None = None,
              headers: dict | None = None, limit: int = MAX_DOWNLOAD) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "StretchBIT-updater/1.0",
                                                          **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return _read_limited(resp, limit)


# ---------- зеркало на GitHub ----------
class MirrorError(Exception):
    pass


_manifest_cache: dict = {}


def mirror_base() -> str:
    """Отдельный от обновлений программы репозиторий подписанных баз."""
    if not appinfo.FEEDS_REPO or not FEEDS_PUBLIC_KEY:
        raise MirrorError("Зеркало баз не настроено для этой сборки")
    repo = appinfo.FEEDS_REPO.removeprefix("https://github.com/").removesuffix(".git")
    return f"https://raw.githubusercontent.com/{repo}/refs/heads/{MIRROR_BRANCH}/"


def reset_mirror() -> None:
    """Перечитать manifest.json при следующем обращении (новое обновление баз)."""
    _manifest_cache.clear()


def _verify_feeds_signature(data: dict) -> None:
    """Подпись манифеста баз. Если публичный ключ задан — манифест обязан быть подписан им:
    Без закреплённого ключа зеркало не принимается, TOFU и unsigned fallback нет."""
    if not FEEDS_PUBLIC_KEY:
        raise MirrorError("не настроен публичный ключ подписи баз (FEEDS_PUBLIC_KEY)")
    sig = data.get("signature")
    if not isinstance(sig, str) or len(sig) != 128:
        raise MirrorError("манифест баз не подписан")
    try:
        import ed25519
        ok = ed25519.verify(bytes.fromhex(FEEDS_PUBLIC_KEY), ed25519.signable(data),
                            bytes.fromhex(sig))
    except (ValueError, ImportError):
        ok = False
    if not ok:
        raise MirrorError("подпись манифеста баз не сошлась")


def _validate_manifest(data):
    if data.get("version") != MIRROR_MANIFEST_VERSION or not isinstance(
            data.get("files"), dict):
        raise MirrorError("незнакомый manifest.json")
    _verify_feeds_signature(data)
    age = time.time() - float(data.get("generated", 0))
    if age < -300:
        raise MirrorError("время манифеста баз находится в будущем")
    if age > MIRROR_MAX_AGE:
        raise MirrorError(f"зеркало не обновлялось {int(age // 86400)} дн.")


def probe_sources():
    """Проверка из GUI. Не трогает кэш обновления и не использует API-ключи."""
    files = {}
    try:
        base = mirror_base()
        data = json.loads(_download(base + "manifest.json", timeout=12, limit=1024 * 1024))
        _validate_manifest(data)
        files = data["files"]
        yield "Манифест · подпись и срок проверены"
    except Exception as error:
        yield "Манифест · " + fs.REASONS[fs.error_kind(error)]
    targets = [(fs.NAMES[k], url, b"PK") for k, (url, _) in RULE_SOURCES.items()]
    targets.extend((fs.NAMES[Path(k).stem], url, b"") for k, (url, _) in C2_TEXT_FEEDS.items())
    targets.extend([("JA3", SSLBL_JA3, b""), ("LOLDrivers", LOLDRIVERS_URL, b"")])
    lists = sorted((k for k in files if re.fullmatch(r"virusshare_\d{5}", k)), reverse=True)[:50]
    last = int(lists[0][-5:]) if lists else VIRUSSHARE_FIRST_GUESS
    targets.append((f"VirusShare {last}", VIRUSSHARE_URL.format(n=last), b""))
    for key in ["malwarebazaar", "threatfox", "urlhaus", "feodo", "sslbl", "ja3", *lists]:
        item = files.get(key)
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_-]+-\d{12}\.[a-z0-9]+\.gz", name):
            yield f"Зеркало · {key} · нет файла"
            continue
        targets.append(("Зеркало · " + key, base + name, b"\x1f\x8b"))
    for title, url, prefix in targets:
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "StretchBIT-updater/1.0"})
            with urllib.request.urlopen(request, timeout=12) as response:
                sample = response.read(512)
                if not sample or not sample.startswith(prefix) or sample.lstrip().lower().startswith(b"<"):
                    raise ValueError()
                yield f"{title} · HTTP {response.status}"
        except Exception as error:
            yield f"{title} · {fs.REASONS[fs.error_kind(error)]} {getattr(error, 'code', '')}"


def _mirror_manifest() -> dict:
    if "data" in _manifest_cache:
        return _manifest_cache["data"]
    if "error" in _manifest_cache:
        error = MirrorError(_manifest_cache["error"])
        error.cached = True
        error.feed_reason = _manifest_cache.get("reason")
        raise error
    try:
        data = json.loads(_retry_read(lambda: _download(mirror_base() + "manifest.json", timeout=DOWNLOAD_TIMEOUT)))
        _validate_manifest(data)
    except MirrorError as e:
        _manifest_cache["error"] = str(e)
        raise
    except Exception as e:  # нет сети, 404 (выпуска ещё нет), битый JSON
        _manifest_cache["error"] = _error(e)
        error = MirrorError(_manifest_cache["error"])
        error.cached = True
        error.feed_reason = _manifest_cache["reason"] = fs.error_kind(e)
        raise error from e
    _manifest_cache["data"] = data
    return data


def _gunzip(packed: bytes, limit: int = MIRROR_MAX_SIZE) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = d.decompress(packed, limit + 1)
    if len(raw) > limit or d.unconsumed_tail:
        raise MirrorError("файл зеркала больше допустимого")
    if not d.eof:
        raise MirrorError("файл зеркала обрезан")
    return raw


def mirror_file(kind: str) -> bytes:
    """Ответ источника из зеркала (распакованный), с проверкой SHA-256 по manifest.json."""
    entry = _mirror_manifest()["files"].get(kind)
    if not entry:
        raise MirrorError("в зеркале нет (задание зеркала не скачало)")
    name = str(entry.get("name", ""))
    if not re.fullmatch(r"[a-z0-9_-]+-\d{12}\.[a-z0-9]+\.gz", name):
        raise MirrorError("странное имя файла в manifest.json")
    packed = _download(mirror_base() + name, timeout=DOWNLOAD_TIMEOUT)
    if hashlib.sha256(packed).hexdigest() != str(entry.get("sha256", "")).lower():
        raise MirrorError("SHA-256 не совпал")
    return _gunzip(packed)


def _fetch(kind: str, direct, check=None, prefer_direct: bool = False) -> tuple[bytes, str]:
    """Ответ источника: из зеркала или напрямую (direct — функция без аргументов или None,
    если напрямую нельзя: нет ключа). check(raw) поднимает исключение на чужой ответ — тогда
    пробуется следующий путь. (данные, откуда). Ошибки прямого пути — только тип: в адресе
    MalwareBazaar и URLhaus ключ."""
    def validate(read):
        raw = read()
        if check:
            check(raw)
        return raw

    ways = [("mirror", lambda: validate(lambda: mirror_file(kind)))]
    if direct:
        ways.append(("direct", partial(validate, direct)))
    if prefer_direct:
        ways.reverse()
    try:
        raw, channel = fs.request(kind, ways)
    except Exception as exc:
        # Не раскрывать URL прямой загрузки с ключом.
        raise MirrorError(str(exc) if isinstance(exc, MirrorError) else type(exc).__name__) from None
    return raw, "зеркало" if channel == "mirror" else "напрямую"


def _marker(text: str, where: int = 4096):
    def check(raw: bytes) -> None:
        if text.encode() not in raw[:where]:
            raise ValueError("неожиданный ответ сервера")
    return check


def _get_key() -> str:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key and KEY_FILE.exists():
        key = KEY_FILE.read_text(encoding="utf-8").strip()
    return key


def _write_atomic(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    if isinstance(data, str):
        tmp.write_text(data, encoding="utf-8")
    else:
        tmp.write_bytes(data)
    os.replace(tmp, path)


def _read_hash_lines(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")}


def _merge_hashes(path: Path, title: str, new: set[str]) -> tuple[int, int]:
    """Добавляет хэши в текстовую базу (она накапливается). (новых, всего)."""
    old = _read_hash_lines(path)
    merged = old | new
    _write_atomic(path, f"# {title}\n" + "\n".join(sorted(merged)) + "\n")
    return len(merged - old), len(merged)


def _error(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"


# ---------- хэши ----------
def update_hashes(export_name: str = "recent.csv") -> bool:
    """MalwareBazaar: файлы за последние двое суток (с ключом abuse.ch или из зеркала)."""
    key = _get_key()
    direct = (lambda: _download(MB_URL.format(key=key, name=export_name))) if key else None
    try:
        def check(raw):
            if not re.search(rb"(?im)^[^#\r\n]*?\b[a-f0-9]{64}\b", raw):
                raise ValueError("список не содержит SHA-256")
        raw, where = _fetch("malwarebazaar", direct, check, prefer_direct=bool(key))
    except MirrorError as e:  # ключ в сообщение не выводим: в адресе он есть, в тексте ошибки нет
        print(f"MalwareBazaar: не удалось скачать ({e})")
        return False
    new = set()
    for line in raw.decode("utf-8", errors="ignore").splitlines():
        if line.startswith("#"):
            continue
        m = SHA256_RE.search(line)
        if m:
            new.add(m.group(0).lower())
    added, total = _merge_hashes(FEEDS_DIR / "malwarebazaar.txt", "MalwareBazaar (abuse.ch)", new)
    fs.note("malwarebazaar", items=total)
    print(f"MalwareBazaar ({where}): получено {len(new)}, новых {added}, всего {total}")
    return True


def _threatfox_check(raw: bytes) -> None:
    status = json.loads(raw).get("query_status")
    if status != "ok":
        raise ValueError(f"ответ {status!r}")


def _threatfox_iocs(key: str) -> tuple[list[dict], str]:
    """IOC за неделю: (список, откуда). Без ключа — только зеркало."""
    body = json.dumps({"query": "get_iocs", "days": THREATFOX_DAYS}).encode()
    direct = (lambda: _download(THREATFOX_API, data=body, headers={"Auth-Key": key})) \
        if key else None
    raw, where = _fetch("threatfox", direct, _threatfox_check, prefer_direct=bool(key))
    return json.loads(raw).get("data") or [], where


def update_threatfox() -> bool:
    """ThreatFox: хэши файлов (SHA-256, MD5) и адреса C2 (ip:port) за неделю."""
    try:
        iocs, where = _threatfox_iocs(_get_key())
    except MirrorError as e:
        print(f"ThreatFox: не удалось скачать ({e})")
        return False
    print(f"ThreatFox ({where}): записей {len(iocs)}")

    hashes, c2, domains = set(), {}, {}
    today = time.strftime("%Y-%m-%d")
    for ioc in iocs:
        kind, value = ioc.get("ioc_type"), str(ioc.get("ioc", "")).strip().lower()
        if kind in ("sha256_hash", "md5_hash"):
            hashes.add(value)
        elif kind == "ip:port":
            ip = _parse_ip(value.rsplit(":", 1)[0])
            if ip:
                c2[ip] = today
        elif kind == "domain":
            # URL IOC относится к конкретному адресу/пути, не всему домену.
            # DNS не видит URL path и не может доказать обращение к этому IOC.
            host = _host(value)
            if host:
                domains[host] = today
    added, total = _merge_hashes(FEEDS_DIR / "threatfox.txt", "ThreatFox (abuse.ch)", hashes)
    fs.note("threatfox", items=total)
    print(f"ThreatFox: хэшей новых {added}, всего {total}")

    # адреса C2 живут недолго: храним, пока их упоминали за последние C2_KEEP_DAYS дней
    state = _keep_recent(NETFEEDS_DIR / "threatfox_state.json", c2)
    _write_atomic(NETFEEDS_DIR / "threatfox.txt",
                  "# ThreatFox (abuse.ch), ip:port\n" + "\n".join(sorted(state)) + "\n")
    print(f"ThreatFox: адресов C2 {len(state)}")
    # Прежний state смешивал domain IOC с хостами URL. Его нельзя переносить как
    # удостоверенные domain IOC; новый state наполняется только явными доменами.
    kept = _keep_recent(NETFEEDS_DIR / "threatfox_domain_iocs_state.json", domains)
    from networkmonitor.domains import shared_service
    kept = {host: day for host, day in kept.items() if not shared_service(host)}
    _write_atomic(DOMAINS_DIR / "threatfox.txt",
                  "# ThreatFox (abuse.ch), домены\n" + "\n".join(sorted(kept)) + "\n")
    print(f"ThreatFox: доменов {len(kept)}")
    return True


def _keep_recent(state_file: Path, seen: dict[str, str]) -> dict[str, str]:
    """Значение -> день последнего упоминания; старше C2_KEEP_DAYS дней выбрасываются."""
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    state.update(seen)
    border = time.strftime("%Y-%m-%d", time.localtime(time.time() - C2_KEEP_DAYS * 86400))
    state = {k: day for k, day in state.items() if day >= border}
    _write_atomic(state_file, json.dumps(state, indent=0, sort_keys=True))
    return state


def _host(value: str) -> str | None:
    """Домен из ioc ThreatFox: «evil.com», «evil.com:443», «https://evil.com/path»."""
    value = value.strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].strip(".")
    if _parse_ip(value) or not DOMAIN_RE.match(value):
        return None
    from networkmonitor.domains import shared_service
    if shared_service(value):  # GitHub, Discord и т. п.: опасна ссылка, а не весь домен
        return None
    return value


def _virusshare_exists(n: int, timeout: int = VIRUSSHARE_PROBE_TIMEOUT) -> bool:
    req = urllib.request.Request(VIRUSSHARE_URL.format(n=n), method="HEAD",
                                 headers={"User-Agent": "StretchBIT-updater/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


def _virusshare_last(hint: int) -> int | None:
    """Номер последнего списка: от подсказки вверх удвоением и двоичным поиском. Не больше
    VIRUSSHARE_PROBES HEAD-запросов и VIRUSSHARE_SPAN в сторону: раньше 404 на подсказку
    включал перебор вниз по одному — до 505 запросов, десятки минут (21.11.2026).
    None — рядом с подсказкой не нашли ни одного списка."""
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


def md5_bin(raw: bytes) -> bytes:
    """Текстовый список MD5 -> отсортированные 16-байтные записи (для поиска в mmap)."""
    lines = (line.strip() for line in raw.splitlines())
    items = {bytes.fromhex(line.decode()) for line in lines if MD5_LINE_RE.match(line)}
    return b"".join(sorted(items))


def _md5_list(raw):
    data = md5_bin(raw)
    if not data:
        raise ValueError("список не содержит MD5")
    return data


def _available_lists():
    result = set()
    for path in FEEDS_DIR.glob("virusshare_*.md5.bin"):
        match = re.fullmatch(r"virusshare_(\d+)\.md5\.bin", path.name)
        if match and path.is_file():
            size = path.stat().st_size
            if size > 0 and size % 16 == 0:
                result.add(int(match.group(1)))
    return result


def update_virusshare(files: int = VIRUSSHARE_FILES, progress=None, part=None) -> bool | str:
    """VirusShare: списки MD5. Каждый список не меняется, поэтому качаем только новые.
    Хранятся двоичными файлами feeds/virusshare_NNNNN.md5.bin."""
    state_file = FEEDS_DIR / "virusshare.json"
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    hint = int(state.get("last", VIRUSSHARE_FIRST_GUESS))
    try:
        last = _virusshare_last(hint)
    except Exception as e:
        print(f"VirusShare: сайт недоступен ({_error(e)}), пробую зеркало")
        return _virusshare_from_mirror(files, progress, part)
    if last is None:
        print(f"VirusShare: последний список не найден около {hint} — "
              "сайт сменил нумерацию или не отвечает; пробую зеркало")
        return _virusshare_from_mirror(files, progress, part)
    return _load_lists(last, files, progress, part)


def _load_lists(last, files, progress, part, mirror_lists=None):
    if progress:
        progress(f"VirusShare: последний список {last}")
    wanted = list(range(last, max(-1, last - files), -1))
    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    have = _available_lists()
    missing = [n for n in wanted if n not in have]
    deadline = time.monotonic() + VIRUSSHARE_BUDGET
    prefer_mirror = mirror_lists is not None
    loaded, failed = 0, 0
    for i, n in enumerate(missing, 1):
        if progress:
            progress(f"VirusShare: список {i} из {len(missing)}")
        if part:
            part((i - 1) / len(missing))
        if time.monotonic() >= deadline:
            fs.note("virusshare", reason="budget")
            print(f"VirusShare: не успел за {VIRUSSHARE_BUDGET // 60} мин — "
                  f"осталось {len(missing) - i + 1}, докачаю в следующий раз")
            break
        # Доверяем только номерам из проверенного манифеста или собственного поиска на сайте.
        if mirror_lists is not None and n not in mirror_lists:
            failed += 1
            fs.note("virusshare", reason="missing")
            continue
        options = [("direct", lambda n=n: _md5_list(_download(VIRUSSHARE_URL.format(n=n),
                                                               timeout=DOWNLOAD_TIMEOUT))),
                   ("mirror", lambda n=n: _md5_list(mirror_file(f"virusshare_{n:05d}")))]
        if prefer_mirror:
            options.reverse()
        try:
            data, channel = fs.request("virusshare", options, number=n, deadline=deadline)
            prefer_mirror = channel == "mirror"
        except Exception as error:
            print(f"VirusShare {n:05d}: {type(error).__name__}")
            failed += 1
            continue
        _write_atomic(FEEDS_DIR / f"virusshare_{n:05d}.md5.bin", data)
        loaded += 1
    present = set(wanted) & _available_lists()
    # Сохранять прежнее покрытие, пока замена не получена полностью.
    obsolete = have - present if len(present) == len(wanted) else set()
    for n in obsolete:
        try:
            (FEEDS_DIR / f"virusshare_{n:05d}.md5.bin").unlink()
        except OSError:
            pass  # файл открыт сканером: удалится при следующем обновлении
    _write_atomic(FEEDS_DIR / "virusshare.json", json.dumps({"last": last}))
    total = sum(p.stat().st_size // 16 for p in FEEDS_DIR.glob("virusshare_*.md5.bin"))
    if not missing:
        print(f"VirusShare: все списки на месте, MD5 всего {total}")
    else:
        print(f"VirusShare: списков скачано {loaded}"
              + (f", с ошибкой {failed}" if failed else "") + f", MD5 всего {total}")
    fs.note("virusshare", items=len(present), total=len(wanted))
    if len(present) < len(wanted):
        _missing(f"VirusShare ({len(present)}/{len(wanted)})")
    return True if len(present) == len(wanted) else ("partial" if loaded else False)


def _virusshare_from_mirror(files: int, progress, part) -> bool | str:
    """VirusShare из зеркала (ветка feeds): прямое обращение к virusshare.com у конечных
    пользователей часто отваливается по таймауту. Списки те же, что и прямые, только с
    raw.githubusercontent.com. Состояние (последний номер) пишется в virusshare.json."""
    try:
        manifest = _mirror_manifest()
    except MirrorError as e:
        fs.failure("virusshare", e)
        print(f"VirusShare: зеркало недоступно: {e}")
        return False
    lists = {int(m.group(1)): key for key in manifest["files"]
             if (m := re.match(r"virusshare_(\d+)$", key))}
    if not lists:
        fs.note("virusshare", reason="missing")
        print("VirusShare: в зеркале нет списков (задание зеркала не скачало)")
        return False
    return _load_lists(max(lists), files, progress, part, lists)


# ---------- правила YARA ----------
RULES_ETAGS = ".etags.json"   # в community/: источник -> ETag последнего разобранного архива
MAX_RULE = 8 * 2**20          # одно правило — не больше (обычные — десятки КБ)
MAX_RULES_TOTAL = 256 * 2**20  # суммарно распакованных правил одного источника
MAX_RULE_FILES = 20000        # файлов правил в архиве (signature-base — порядка 10 тыс.)


def _zip_symlink(info) -> bool:
    import stat
    return stat.S_ISLNK(info.external_attr >> 16)


def _download_changed(url: str, etag: str, timeout: int = DOWNLOAD_TIMEOUT) -> tuple[bytes | None, str]:
    """Скачать, только если файл изменился: If-None-Match с прежним ETag (архивы GitHub —
    codeload — отвечают 304 без тела). None — не изменился. Сервер, не понявший заголовок,
    но вернувший тот же ETag, тоже «не изменился»: тело тогда не читается."""
    headers = {"User-Agent": "StretchBIT-updater/1.0"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            new = resp.headers.get("ETag") or ""
            if etag and new == etag:
                return None, etag
            return _read_limited(resp, MAX_DOWNLOAD), new
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None, etag
        raise


def _load_etags() -> dict:
    try:
        data = json.loads((COMMUNITY_RULES_DIR / RULES_ETAGS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}


def _has_rules(folder: Path) -> bool:
    return folder.is_dir() and any(folder.glob("*.yar*"))


def _install_rules(target, data, inner):
    # Временные файлы не должны попадать в подсчёт и компиляцию правил.
    # Обычный mkdir наследует ACL баз. У закрытого TEMP службы GUI не сможет читать правила.
    parent = target.parent.parent
    if parent.name == "rules":
        parent = parent.parent
    staging = parent / (".rules-" + uuid.uuid4().hex)
    staging.mkdir()
    fresh, previous = staging / "new", staging / "previous"
    try:
        fresh.mkdir()
        count = total = 0
        too_big = False
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for item in zf.infolist():
                if item.is_dir() or _zip_symlink(item):
                    continue
                if not (item.filename.lower().endswith((".yar", ".yara"))
                        and inner in item.filename):
                    continue
                if count >= MAX_RULE_FILES or item.file_size > MAX_RULE \
                        or total + item.file_size > MAX_RULES_TOTAL:
                    too_big = True
                    break
                body = zf.read(item)
                if len(body) > MAX_RULE or total + len(body) > MAX_RULES_TOTAL:
                    too_big = True
                    break
                # пишем под собственным именем, пути из архива не используем
                out = fresh / Path(item.filename).name
                if ":" in out.name:
                    raise ValueError("недопустимое имя файла правила")
                if out.exists():
                    out = fresh / f"{count}_{out.name}"
                    while out.exists():
                        out = fresh / ("_" + out.name)
                out.write_bytes(body)
                total += len(body)
                count += 1
        if too_big or not count:
            raise ValueError("архив пуст или превышает ограничения правил")
        if target.exists():
            target.rename(previous)
        try:
            fresh.rename(target)
        except OSError:
            if previous.exists():
                previous.rename(target)
            raise
        if previous.exists():
            shutil.rmtree(previous)
        return count
    finally:
        if not previous.exists():  # если даже откат не удался, сохранить старую копию
            shutil.rmtree(staging, ignore_errors=True)


def _group_result(successes, total):
    return False if not successes else True if successes == total else "partial"


def update_rules(part=None) -> bool | str:
    """Сбой одного архива не должен прерывать обновление остальных."""
    successes = 0
    COMMUNITY_RULES_DIR.mkdir(parents=True, exist_ok=True)
    etags = _load_etags()
    for index, (name, (url, inner)) in enumerate(RULE_SOURCES.items()):
        if part:
            part(index / len(RULE_SOURCES))
        if not fs.wanted(name):
            successes += 1
            continue
        fs.start(name)
        target = COMMUNITY_RULES_DIR / name
        try:
            known = etags.get(name, "") if _has_rules(target) else ""
            (data, etag), _ = fs.request(name, [("direct", partial(_download_changed, url, known))])
            if data is None:
                if not known:
                    raise ValueError("нет локальных правил для ответа 304")
                print(f"Правила {name}: без изменений")
            else:
                count = _install_rules(target, data, inner)
                etags.pop(name, None)
                if etag:
                    etags[name] = etag
                print(f"Правила {name}: файлов {count}")
            fs.finish(name, True, items=count if data is not None else sum(1 for _ in target.glob("*.yar*")))
            successes += 1
        except Exception as error:
            if isinstance(error, (ValueError, zipfile.BadZipFile)):
                fs.note(name, reason="invalid")
            fs.failure(name, error)
            _missing(f"YARA ({name})")
            print(f"Правила {name}: не удалось обновить: {_error(error)}")
    try:
        _write_atomic(COMMUNITY_RULES_DIR / RULES_ETAGS, json.dumps(etags, indent=1))
    except OSError as e:
        print(f"Правила: ETag не сохранены: {_error(e)}")
    # прежняя версия складывала signature-base прямо в community/
    for old in list(COMMUNITY_RULES_DIR.glob("*.yar")) + list(COMMUNITY_RULES_DIR.glob("*.yara")):
        if (COMMUNITY_RULES_DIR / "signature-base").is_dir():
            old.unlink()
    return _group_result(successes, len(RULE_SOURCES))


# ---------- адреса C2 ----------
def _parse_ip(text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(text.strip().strip("[]"))
    except ValueError:
        return None
    return None if (ip.is_private or ip.is_loopback or ip.is_unspecified) else ip.compressed


def _update_ip_feed(filename, url, marker):
    kind = C2_MIRROR.get(filename)
    if kind:
        raw, _ = _fetch(kind, lambda: _download(url), _marker(marker, 1 << 20))
    else:
        raw, _ = fs.request(Path(filename).stem, [("direct", partial(_download, url))])
    text = raw.decode("utf-8", errors="ignore")
    if marker not in text:
        raise ValueError("неожиданный ответ сервера")
    ips = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ip = _parse_ip(line.split(",")[0])
            if ip:
                ips.add(ip)
    _write_atomic(NETFEEDS_DIR / filename, f"# {url}\n" + "\n".join(sorted(ips)) + "\n")
    fs.finish(Path(filename).stem, True, items=len(ips))
    print(f"C2 {filename}: адресов {len(ips)}")


def update_ips() -> bool | str:
    successes = 0
    for filename, (url, marker) in C2_TEXT_FEEDS.items():
        name = Path(filename).stem
        if not fs.wanted(name):
            successes += 1
            continue
        fs.start(name)
        try:
            _update_ip_feed(filename, url, marker)
            successes += 1
        except Exception as error:
            fs.failure(name, error)
            _missing(f"C2 ({Path(filename).stem})")
            print(f"C2 {filename}: не удалось обновить: {_error(error)}")
    return _group_result(successes, len(C2_TEXT_FEEDS))


# ---------- домены и отпечатки TLS ----------
def update_domains() -> bool | str:
    """URLhaus: домены, с которых раздают вредоносы (с ключом abuse.ch или из зеркала);
    SSLBL: отпечатки JA3 вредоносных TLS-клиентов (зеркало, затем напрямую)."""
    successes = 0
    key = _get_key()
    if not fs.wanted("urlhaus"):
        successes += 1
    else:
        fs.start("urlhaus")
        direct = (lambda: _download(URLHAUS_EXPORT.format(key=key), timeout=DOWNLOAD_TIMEOUT)) if key else None
        try:
            raw, where = _fetch("urlhaus", direct, _marker("URLhaus", 500),
                                prefer_direct=bool(key))
        except MirrorError as e:  # ключ в адресе: в тексте ошибки только тип
            _missing("URLhaus")
            print(f"Домены URLhaus: не удалось скачать ({e})")
        else:
            try:
                text = raw.decode("utf-8", errors="ignore")
                hosts = set()
                rows = csv.reader(line for line in text.splitlines() if not line.startswith("#"))
                for row in rows:  # id, dateadded, url, url_status, ...
                    if len(row) > 2:
                        host = _host(row[2])
                        if host:
                            hosts.add(host)
                _write_atomic(DOMAINS_DIR / "urlhaus.txt",
                              "# URLhaus (abuse.ch), домены из ссылок online\n"
                              + "\n".join(sorted(hosts)) + "\n")
                fs.finish("urlhaus", True, items=len(hosts))
                print(f"Домены URLhaus ({where}): {len(hosts)}")
                successes += 1
            except Exception as e:
                fs.failure("urlhaus", e)
                _missing("URLhaus")
                print(f"Домены URLhaus: не удалось разобрать: {type(e).__name__}")
    if not fs.wanted("ja3"):
        successes += 1
    else:
        fs.start("ja3")
        try:
            raw, _where = _fetch("ja3", lambda: _download(SSLBL_JA3), _marker("ja3_md5", 1 << 20))
            text = raw.decode("utf-8", errors="ignore")
            rows = []
            for line in text.splitlines():
                parts = line.strip().split(",")
                if len(parts) >= 4 and re.fullmatch(r"[0-9a-f]{32}", parts[0]):
                    rows.append(f"{parts[0]}\t{parts[3].strip()}")
            _write_atomic(JA3_DIR / "sslbl.txt", f"# {SSLBL_JA3}\n" + "\n".join(sorted(rows)) + "\n")
            fs.finish("ja3", True, items=len(rows))
            print(f"Отпечатки JA3 SSLBL: {len(rows)}")
            successes += 1
        except Exception as e:
            fs.failure("ja3", e)
            _missing("SSLBL JA3")
            print(f"Отпечатки JA3 SSLBL: не удалось скачать: {_error(e)}")
    return _group_result(successes, 2)


# ---------- уязвимые драйверы ----------
LOLDRIVERS_URL = "https://www.loldrivers.io/api/drivers.json"


def drivers_need_refresh() -> bool:
    """Обновить старый пятиколоночный TSV даже при свежем общем таймере баз."""
    from scanner.drivers import DB_HEADER
    try:
        with (FEEDS_DIR / "loldrivers.tsv").open("rb") as stream:
            return stream.readline(256).rstrip(b"\r\n") != DB_HEADER.encode("ascii") or not stream.read(1)
    except FileNotFoundError:
        return True
    except OSError:
        return False  # при недоступном файле не запускаем скачивание из-за ошибки чтения


def update_drivers() -> bool:
    """LOLDrivers: уязвимые и вредоносные драйверы (без ключа) → feeds/loldrivers.tsv."""
    from scanner.drivers import convert_loldrivers
    try:
        read = partial(_download, LOLDRIVERS_URL, timeout=DOWNLOAD_TIMEOUT)
        raw = fs.request("loldrivers", [("direct", read)])[0] if fs.tracking() else read()
        items = json.loads(raw)
    except Exception as e:
        fs.failure("loldrivers", e)
        print(f"LOLDrivers: не удалось скачать: {_error(e)}")
        return False
    text = convert_loldrivers(items) if isinstance(items, list) else ""
    if text.count("\n") < 2:
        print("LOLDrivers: нет пригодных образцов, прежняя база сохранена")
        return False
    _write_atomic(FEEDS_DIR / "loldrivers.tsv", text)
    fs.note("loldrivers", items=text.count(chr(10)) - 1)
    print(f"LOLDrivers: драйверов {len(items)}, образцов {text.count(chr(10)) - 1}")
    return True


# ---------- всё сразу ----------
def update_all(progress=None, fraction=None):
    """Обновляет все базы. True — всё скачалось; "partial" — часть источников не ответила
    (интервалы докачки в feedstate); False — не ответил ни один (нет сети).
    progress(текст) — что делается; fraction(доля 0..1) — для шкалы на главной: шаги с
    весами по объёму при первом скачивании (VirusShare — ~110 МБ, правила — десятки МБ),
    внутри правил и VirusShare — по архивам и спискам."""
    reset_mirror()  # manifest.json зеркала — один раз за обновление
    done = [0.0]

    def part(weight: float):
        def report(value: float) -> None:
            if fraction:
                fraction(min(1.0, (done[0] + weight * max(0.0, min(1.0, value))) / total))
        return report

    steps = [("адреса C2", lambda p: update_ips(), 3),
             ("домены и JA3", lambda p: update_domains(), 4),
             ("правила YARA", lambda p: update_rules(part=p), 25),
             ("уязвимые драйверы", lambda p: update_drivers(), 4),
             ("MalwareBazaar", lambda p: update_hashes(), 2),
             ("ThreatFox", lambda p: update_threatfox(), 2),
             ("VirusShare", lambda p: update_virusshare(progress=progress, part=p), 60)]
    total = float(sum(weight for _t, _s, weight in steps))
    ok = False
    failed = False
    groups = [tuple(Path(k).stem for k in C2_TEXT_FEEDS), ("urlhaus", "ja3"), tuple(RULE_SOURCES),
              ("loldrivers",), ("malwarebazaar",), ("threatfox",), ("virusshare",)]
    for (title, step, weight), group in zip(steps, groups, strict=True):
        targets = [name for name in group if fs.wanted(name)]
        if not targets:
            done[0] += weight
            continue
        for name in targets:
            fs.start(name)
        if progress:
            progress(f"Обновляю: {title}...")
        part(weight)(0.0)
        issues = _issues.get()
        before = len(issues) if issues is not None else 0
        try:
            step_ok = step(part(weight))
        except Exception as e:  # сбой одного источника не мешает остальным
            step_ok = False
            for name in targets:
                fs.failure(name, e)
            print(f"{title}: ошибка {_error(e)}")
        if len(group) == 1:
            if not step_ok:
                fs.failure(group[0], None)
            fs.finish(group[0], step_ok)
        ok = step_ok or ok
        if step_ok is not True and issues is not None and len(issues) == before:
            _missing(title)
        failed = failed or step_ok is not True
        done[0] += weight
        if fraction:
            fraction(done[0] / total)
    if not ok:
        return False
    return "partial" if failed else True


def bases_missing() -> bool:
    """На диске нет скачанных баз (ни правил YARA, ни списков хэшей VirusShare). Время
    последнего обновления хранится отдельно (у службы — в ProgramData, у окна — в
    настройках) и переживает переустановку и перенос папки программы, а базы — нет: так
    13.11.2026 после переезда из Program Files (x86) служба сутки считала базы свежими."""
    try:
        has_rules = any(COMMUNITY_RULES_DIR.rglob("*.yar*")) if COMMUNITY_RULES_DIR.is_dir() \
            else False
        has_md5 = any(FEEDS_DIR.glob("*.md5.bin")) if FEEDS_DIR.is_dir() else False
    except OSError:
        return False
    return not (has_rules or has_md5)


def needs_update(last_update: float, now: float | None = None, *, partial: float = 0.0) -> bool:
    """Общий график окна и службы, включая докачку недоступных источников."""
    now = time.time() if now is None else now
    return (update_due(last_update, now) or (partial > 0 and now - partial >= RETRY_INTERVAL)
            or bases_missing())


def update_due(last_update: float, now: float | None = None) -> bool:
    """Пора ли обновлять: прошёл UPDATE_INTERVAL с последнего обновления. Отсчёт без
    обновлений ведётся от 1 января 1970 года (last_update = 0), поэтому первый запуск
    программы всегда обновляет базы."""
    now = time.time() if now is None else now
    return now - last_update >= UPDATE_INTERVAL or last_update > now  # часы перевели назад


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what == "all":
        update_all(progress=print)
    if what == "hashes":
        update_hashes()
        update_threatfox()
        update_virusshare(progress=print)
    if what == "rules":
        update_rules()
    if what == "ips":
        update_ips()
        update_domains()
        update_threatfox()
    if what == "domains":
        update_domains()
    if what == "drivers":
        update_drivers()
