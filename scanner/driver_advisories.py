"""Проверка по публичным записям CVE в потоке проверки GUI, вне системного брокера."""
import http.client
import json
import time
from contextlib import closing
from datetime import date

from scanner.drivers import CVE_ID, MATCH_NAME, Driver, version_parts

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


def _status(product: dict, version: tuple[int, ...]) -> str:
    """CVE 5. Не экстраполируем произвольные схемы версий, платформы и изменения внутри диапазона."""
    versions = product.get("versions")
    if not isinstance(versions, list) or not versions or product.get("platforms"):
        return "unknown"
    matches = set()
    for item in versions:
        if not isinstance(item, dict) or item.get("changes"):
            return "unknown"
        start = version_parts(item.get("version"))
        inclusive = "lessThanOrEqual" in item
        if not inclusive and "lessThan" not in item:
            if not start:
                return "unknown"
            inside = version == start
        else:
            if item.get("versionType") != "semver" or (inclusive and "lessThan" in item):
                return "unknown"
            if item.get("version") in ("0", "0.0.0"):
                start = (0, 0, 0, 0)
            end = item.get("lessThanOrEqual" if inclusive else "lessThan")
            stop = version_parts(end)
            if not start or (end != "*" and (not stop or stop < start)):
                return "unknown"
            inside = version >= start and (end == "*" or version < stop or (inclusive and version == stop))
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
    company = _identity(driver.info.get("CompanyName"))
    product = _identity(driver.info.get("ProductName"))
    if not (current and sample and company and product):
        return "unknown"
    if driver.entry.company and company != _identity(driver.entry.company):
        return "unknown"
    # Версия приложения в бюллетене может не совпадать с версией файла .sys.
    if version_parts(driver.info.get("ProductVersion")) != current:
        return "unknown"
    affected = cna.get("affected")
    if not isinstance(affected, list):
        return "unknown"
    results = set()
    for row in affected:
        if not isinstance(row, dict):
            return "unknown"
        if company != _identity(row.get("vendor")) or product != _identity(row.get("product")):
            continue
        if any(row.get(k) for k in ("modules", "programFiles", "programRoutines", "cpes")):
            return "unknown"
        status = _status(row, current)
        if status == "unaffected" and _status(row, sample) != "affected":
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
