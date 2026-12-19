"""Проверка по публичным записям CVE в потоке проверки GUI, вне системного брокера."""
import http.client
import json
import platform
import re
import sys
import time
from contextlib import closing
from datetime import date

from scanner.drivers import CVE_ID, MATCH_NAME, Driver, vendor_key, version_parts, windows_component

MAX_RECORD = 512 * 1024
MAX_LOOKUPS = 6
BUDGET = 6.0


def _fetch(cve: str, timeout: float) -> dict:
    """На фиксированный узел передаётся только CVE ID. Перенаправления не выполняются."""
    if not CVE_ID.fullmatch(cve):
        return {}
    with closing(http.client.HTTPSConnection("cveawg.mitre.org", timeout=timeout)) as conn:
        conn.request("GET", f"/api/cve/{cve}", headers={"Accept": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200:
                return {}
            raw = response.read(MAX_RECORD + 1)
    if len(raw) > MAX_RECORD:
        return {}
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def _identity(value) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.casefold().split())
    return "" if text in ("n/a", "unknown", "*", "-", "unspecified") else text


def _windows_release() -> tuple[str, str, tuple[int, ...]] | None:
    """Название выпуска, архитектура и сборка клиентской Windows из локальной системы."""
    if sys.platform != "win32":
        return None
    import winreg
    os_version = sys.getwindowsversion()
    if os_version.product_type != 1 or os_version.major != 10:
        return None
    arch = {"amd64": "x64-based systems", "arm64": "arm64-based systems",
            "x86": "32-bit systems"}.get(platform.machine().casefold())
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            build = int(winreg.QueryValueEx(key, "CurrentBuild")[0])
            revision = int(winreg.QueryValueEx(key, "UBR")[0])
            release = _identity(winreg.QueryValueEx(key, "DisplayVersion")[0])
    except (OSError, TypeError, ValueError):
        return None
    if not arch or build != os_version.build or revision < 0 or not re.fullmatch(r"[0-9]{2}h[12]", release):
        return None
    product = f"windows {11 if build >= 22000 else 10} version {release}"
    return product, arch, (10, 0, build, revision)


def _contains(item: dict, version: tuple[int, ...], windows: bool) -> bool | None:
    """None означает, что схема сравнения не поддерживается, даже при defaultStatus."""
    start = version_parts(item.get("version"))
    inclusive = "lessThanOrEqual" in item
    if not inclusive and "lessThan" not in item:
        return version == start if start else None
    if inclusive and "lessThan" in item:
        return None
    if item.get("version") in ("0", "0.0.0"):
        start = (0, 0, 0, 0)
    end = item.get("lessThanOrEqual" if inclusive else "lessThan")
    stop = version_parts(end)
    if not start or (end != "*" and (not stop or stop < start)):
        return None
    kind = item.get("versionType")
    if windows:
        # Только числовая ветка Windows, границы из бюллетеня Microsoft.
        if (kind != "custom" or not stop or stop[:3] != version[:3]
                or start[:3] not in (version[:3], (10, 0, 0))
                or not all(re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", v)
                           for v in (item["version"], end))):
            return None
    elif kind == "custom":
        # В произвольной схеме достоверно только совпадение с включённой
        # границей. На этом основании нельзя снять предупреждение.
        if (stop and item.get("status") == "affected"
                and (version == start < stop or inclusive and version in (start, stop))):
            return True
        return None
    elif kind != "semver":
        return None
    return version >= start and (end == "*" or version < stop or (inclusive and version == stop))


def _status(product: dict, version: tuple[int, ...], *, windows=False) -> str:
    """CVE 5. Не экстраполируем неподдерживаемые схемы версий и условия."""
    versions = product.get("versions")
    if not isinstance(versions, list) or not versions or (not windows and product.get("platforms")):
        return "unknown"
    matches = set()
    for item in versions:
        if not isinstance(item, dict) or item.get("changes"):
            return "unknown"
        inside = _contains(item, version, windows)
        if inside is None:
            return "unknown"
        status = item.get("status")
        if status not in ("affected", "unaffected", "unknown"):
            return "unknown"
        if inside:
            matches.add(status)
    if matches:
        return matches.pop() if len(matches) == 1 else "unknown"
    default = product.get("defaultStatus")
    return default if default in ("affected", "unaffected") else "unknown"


def _assess(driver: Driver, cna: dict) -> str:
    current = version_parts(driver.version)
    sample = version_parts(driver.entry.version)
    company = vendor_key(_identity(driver.info.get("CompanyName")))
    product = _identity(driver.info.get("ProductName"))
    if not (current and sample and company and product):
        return "unknown"
    if driver.entry.company and company != vendor_key(driver.entry.company):
        return "unknown"
    # Версия приложения в бюллетене может не совпадать с версией файла .sys.
    if version_parts(driver.info.get("ProductVersion")) != current:
        return "unknown"
    affected = cna.get("affected")
    if not isinstance(affected, list):
        return "unknown"
    windows = windows_component(driver)
    if windows:
        provider = cna.get("providerMetadata")
        release = _windows_release()
        if not release or not isinstance(provider, dict) or _identity(provider.get("shortName")) != "microsoft":
            return "unknown"
        product, arch, system = release
        if system[:3] != current[:3]:
            return "unknown"
    results = set()
    for row in affected:
        if not isinstance(row, dict):
            return "unknown"
        if company != vendor_key(row.get("vendor")) or product != _identity(row.get("product")):
            continue
        if windows:
            platforms = row.get("platforms")
            if not isinstance(platforms, list) or not platforms:
                return "unknown"
            if arch not in {_identity(p) for p in platforms}:
                continue
        if any(row.get(k) for k in ("modules", "programFiles", "programRoutines", "cpes")):
            return "unknown"
        status = _status(row, current, windows=windows)
        if windows and _status(row, system, windows=True) != status:
            return "unknown"
        if status == "unaffected" and _status(row, sample, windows=windows) != "affected":
            return "unknown"
        results.add(status)
    return results.pop() if len(results) == 1 else "unknown"


def _result(driver: Driver, cve: str, data: dict) -> tuple[str, str]:
    meta = data.get("cveMetadata")
    containers = data.get("containers")
    if (not isinstance(meta, dict) or meta.get("state") != "PUBLISHED" or meta.get("cveId") != cve
            or not isinstance(containers, dict) or not isinstance(containers.get("cna"), dict)):
        return "unknown", f"{cve} — нет подтверждённых данных"
    cna = containers["cna"]
    status = _assess(driver, cna)
    text = {"affected": "версия затронута", "unaffected": "версия не затронута",
            "unknown": "нужно сверить с бюллетенем производителя"}[status]
    if status == "unknown" and windows_component(driver):
        text = "нет однозначного ответа для сборки и архитектуры Windows"
    published = cna.get("datePublic") or meta.get("datePublished")
    if isinstance(published, str):
        try:
            day = date.fromisoformat(published[:10])
        except ValueError:
            pass
        else:
            text += f". Публикация {day:%d.%m.%Y}"
            if driver.installed_on > day.isoformat():
                text += ". Устройство установлено позже, исправление этим не подтверждается"
    return status, f"{cve} — {text}"


class ReviewBatch:
    """Ограниченный бюджет запросов и общий кэш ответов, включая ошибки, на одну проверку."""

    def __init__(self, cancel=None):
        self.cancel = cancel
        self.cache = {}
        self.deadline = None

    def _record(self, cve: str) -> dict:
        if cve in self.cache:
            return self.cache[cve]
        if self.deadline is None:
            self.deadline = time.monotonic() + BUDGET
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or len(self.cache) >= MAX_LOOKUPS or not CVE_ID.fullmatch(cve):
            return {}
        try:
            data = _fetch(cve, min(2.5, remaining))
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            data = {}
        self.cache[cve] = data
        return data

    def review(self, driver: Driver) -> None:
        entry = driver.entry
        if (driver.excluded or not entry or driver.match != MATCH_NAME
                or entry.category != "vulnerable driver" or driver.comparison == "distant"):
            return
        driver.advisory = "unknown"
        if not entry.cves:
            driver.review = ("В базе нет номера CVE. Проверьте бюллетень производителя." if entry.version
                             else "Версия и CVE отсутствуют. Обновите базу LOLDrivers.")
            return
        statuses, lines = set(), []
        for cve in entry.cves:
            if self.cancel and self.cancel.is_set():
                return
            status, text = _result(driver, cve, self._record(cve))
            lines.append(text)
            statuses.add(status)
        driver.review = "\n".join(lines)
        if "affected" in statuses:
            driver.advisory = "affected"
        elif statuses == {"unaffected"} and not entry.incomplete and driver.comparison == "near":
            driver.advisory = "unaffected"
