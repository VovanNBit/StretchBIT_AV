"""LOLDrivers, даты установки и автоматическая сверка CVE. Без настоящей сети и служб."""
import ctypes
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from scanner import driver_advisories as review, drivers, extras
from service import toolclient, toolviews

CVE = "CVE-2026-12345"
SAMPLE = b"fixture file"
SHA = hashlib.sha256(SAMPLE).hexdigest()


def _record(cve=CVE):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve, "datePublished": "2026-07-03T19:00:00Z"},
            "containers": {"cna": {"affected": [{
                "vendor": "Example", "product": "Adapter", "defaultStatus": "unaffected",
                "versions": [{"version": "0", "versionType": "semver",
                              "lessThan": "1.4.8", "status": "affected"}]}]}}}


@pytest.fixture
def requests(monkeypatch):
    fetched = []

    def fetch(cve, timeout):
        fetched.append(cve)
        assert 0 < timeout <= 2.5
        return _record(cve)

    monkeypatch.setattr(review, "_fetch", fetch)
    return fetched


@pytest.fixture
def check(tmp_path, monkeypatch, requests):
    path = tmp_path / "device.sys"
    path.write_bytes(SAMPLE)
    db_path = tmp_path / "sample.tsv"
    monkeypatch.setattr(drivers, "installation_date", lambda name: "2026-08-09")

    def run(actual="1.5.0", versions=("1.4.6",), *, sha="a" * 64, auth="", cves=(CVE,),
            category="vulnerable driver", company="Example", product_version=None):
        data = {"Category": category, "CVE": list(cves), "Created": "2020-12-01",
                "Commands": {"Description": "example\tdata\nexample"},
                "KnownVulnerableSamples": [
                    {"FileVersion": v, "Company": "Example", "SHA256": sha,
                     "Date": "2019-09-10", "Filename": "DEVICE.SYS", "Authentihash": {"SHA256": auth}}
                    for v in versions]}
        db_path.write_text(drivers.convert_loldrivers([data]), encoding="utf-8")
        monkeypatch.setattr(drivers, "file_info", lambda p: {
            "FileVersion": actual, "ProductVersion": actual if product_version is None else product_version,
            "CompanyName": company, "ProductName": "Adapter"})
        return drivers.check(drivers.Driver(str(path), service="Demo"), drivers.load_db(db_path))
    return run


@pytest.mark.parametrize("version,comparison", [
    ("1.4.6", "older"), ("1.4.5", "older"), ("1.4.7", "near"), ("1.4.8", "near"),
    ("1.5.0", "near"), ("1.6.10", "near"), ("1.7.0", "distant"), ("1.10.0", "distant"),
    ("2.0.0", "distant"), ("1.5.x", "unknown"), ("2.0.0-beta", "unknown"), ("", "unknown")])
def test_gap_and_automatic_lookup(check, requests, version, comparison):
    d = check(version)
    assert d.match == drivers.MATCH_NAME and d.comparison == comparison
    if comparison == "distant":
        review.ReviewBatch().review(d)
        assert not requests and d.level == "clean" and "новее" in d.verdict()
    else:
        assert d.level == "warning"
        review.ReviewBatch().review(d)
        assert requests == [CVE]
        if comparison != "near":
            assert d.level == "warning"


def test_latest_sample_and_ambiguous_names(check):
    rows = ("1.6.0", "1.4.6", "1.5.0")
    for versions in (rows, tuple(reversed(rows))):
        d = check("1.7.0", versions)
        assert d.comparison == "near" and d.entry.version == "1.6.0"
    assert check("2.0", ("1.4", "")).level == "warning"
    assert check("2.0", ("0.0.0.0",)).level == "warning"
    assert check("2.0", company="Different").level == "warning"
    assert check("2.0", category="malicious").level == "warning"
    assert check("1.5", ("1, 4, 6, 0",)).comparison == "near"
    assert drivers.version_parts("1.10.0.0 (build)") > drivers.version_parts("1.9.9")


def test_hash_even_after_install_and_large_version_change(check, monkeypatch, requests):
    direct = check("2.0", sha=SHA)
    monkeypatch.setattr(drivers, "authentihash", lambda _: "b" * 64)
    signed_again = check("2.0", auth="b" * 64)
    assert direct.match == drivers.MATCH_HASH and signed_again.match == drivers.MATCH_AUTH
    for d in (direct, signed_again):
        review.ReviewBatch().review(d)
        assert d.level == "danger" and d.installed_on == "2026-08-09"
    assert not requests


def test_disclosure_not_sample_creation_and_fix_boundary(check, requests):
    batch = review.ReviewBatch()
    d = check("1.4.7")
    batch.review(d)
    assert d.advisory == "affected" and d.level == "warning"
    assert "03.07.2026" in d.review and "позже" in d.review and "2019" not in d.review
    newer = check("1.4.8")
    batch.review(newer)
    assert newer.advisory == "unaffected" and newer.level == "clean"
    assert requests == [CVE]


def test_unknown_vendor_unsupported_ranges_and_failures_keep_warning(check, monkeypatch):
    for d in (check(company="Another"), check(product_version="4.0"), check(cves=())):
        review.ReviewBatch().review(d)
        assert d.level == "warning" and d.review
    record = _record()
    record["containers"]["cna"]["affected"][0]["versions"][0]["versionType"] = "custom"
    for data in ({}, _record("CVE-2026-99999"), record, {"cveMetadata": []}):
        monkeypatch.setattr(review, "_fetch", lambda *args, data=data: data)
        d = check()
        review.ReviewBatch().review(d)
        assert d.level == "warning"
    calls = []

    def offline(*args):
        calls.append(args)
        raise TimeoutError

    monkeypatch.setattr(review, "_fetch", offline)
    batch = review.ReviewBatch()
    d = check()
    batch.review(d)
    batch.review(d)
    assert d.level == "warning" and len(calls) == 1


def test_budget_cancellation_and_missing_cve_never_clear(check, requests, monkeypatch):
    monkeypatch.setattr(review, "MAX_LOOKUPS", 1)
    d = check(cves=(CVE, "CVE-2026-54321", "bad/../../url"))
    assert d.entry.cves == (CVE, "CVE-2026-54321")
    cancel = threading.Event()
    cancel.set()
    review.ReviewBatch(cancel).review(d)
    assert d.level == "warning" and not requests
    d.excluded = True
    review.ReviewBatch().review(d)
    assert not requests
    d.excluded = False
    review.ReviewBatch().review(d)
    assert d.level == "warning" and requests == [CVE]


def test_legacy_feed_and_reset(tmp_path, check, requests):
    d = check()
    old = tmp_path / "old.tsv"
    old.write_text("a\t\tvulnerable driver\tdevice.sys\ttest\n")
    db = drivers.load_db(old)
    drivers.check(d, db)
    review.ReviewBatch().review(d)
    assert d.level == "warning" and not requests and "CVE" in d.review
    drivers.check(d, drivers.Database())
    assert d.entry is None and d.level == "clean" and not d.review and not d.installed_on


def test_system_folder_requires_vendor(tmp_path, check, monkeypatch):
    monkeypatch.setattr(drivers, "_system_root", lambda: str(tmp_path))
    assert check(company="Microsoft").entry is None
    assert check().comparison == "near"


def test_install_date_via_cfgmgr32(monkeypatch):
    def locate(node, device_id, flags):
        assert device_id == "unit"
        return 0

    def read(node, key, kind, value, length, flags):
        assert key._obj.pid == 100 and length._obj.value == 8
        kind._obj.value = 0x10
        value._obj.value = (drivers.datetime(2026, 8, 9) - drivers.datetime(1601, 1, 1)).days * 86400 * 10**7
        return 0

    cfg = SimpleNamespace(CM_Locate_DevNodeW=locate, CM_Get_DevNode_PropertyW=read)
    monkeypatch.setattr(ctypes, "WinDLL", lambda lib: cfg, raising=False)
    monkeypatch.setattr(drivers, "_device_ids", lambda _: ["unit"])
    assert drivers.installation_date("Demo") == "2026-08-09"
    monkeypatch.setattr(drivers, "_device_ids", lambda _: ["old", "new"])
    monkeypatch.setattr(drivers, "_installed_at", lambda x: {"old": "2025-01-01", "new": "2026-08-09"}[x])
    assert not drivers.installation_date("Demo")


def test_request_contains_only_public_id(monkeypatch):
    calls = []

    class Connection:
        def __init__(self, host, timeout):
            assert host == "cveawg.mitre.org"

        def request(self, method, path, headers):
            calls.append((method, path, headers))

        def getresponse(self):
            from io import BytesIO
            stream = BytesIO(json.dumps(_record()).encode())
            stream.status = 200
            return stream

        def close(self):
            pass

    monkeypatch.setattr(review.http.client, "HTTPSConnection", Connection)
    assert not review._fetch(CVE + "/extra", 1)
    assert review._fetch(CVE, 1) == _record()
    assert calls == [("GET", "/api/cve/" + CVE, {"Accept": "application/json"})]


def test_broker_full_scan_and_gui(check, requests, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from toolbox.driverswindow import DriversWindow
    app = QApplication.instance() or QApplication([])
    item = check("1.4.7")
    row = json.loads(json.dumps({"item": asdict(item), "ref": "sample"}))
    assert not requests
    monkeypatch.setattr(toolclient, "available", lambda action: True)
    monkeypatch.setattr(toolclient, "run", lambda action: [row])
    monkeypatch.setattr(drivers, "excluded_hashes", set)
    monkeypatch.setattr(drivers, "load_db", lambda: drivers.Database(by_hash={"x": item.entry}))
    assert toolviews.driver_list()[0].entry.cves == (CVE,)
    results = []
    assert extras.scan_drivers(lambda *args: results.append(args), threading.Event()) == 1
    assert results[0][:2] == ("", "suspicious") and requests == [CVE]
    monkeypatch.setattr(DriversWindow, "_show_windows_state", lambda self: None)
    monkeypatch.setattr("toolbox.driverswindow.activity.record", lambda *args, **kwargs: None)
    window = DriversWindow()
    window.scan()
    import time
    until = time.monotonic() + 3
    while window._busy and time.monotonic() < until:
        app.processEvents()
        time.sleep(0.005)
    assert not window._busy and window.tree.topLevelItemCount() == 1
    assert window.tree.topLevelItem(0).text(1) == "1.4.7"
    assert window.items[0].advisory == "affected" and requests == [CVE, CVE]
    assert Path(window.items[0].path).name == "device.sys"


def test_ambiguous_ranges_and_conflicting_records(check, monkeypatch):
    def fetch(cve, timeout):
        data = _record(cve)
        row = data["containers"]["cna"]["affected"][0]
        if cve != CVE:
            row["versions"] = [{"version": "0", "lessThanOrEqual": "1.5.0",
                                "versionType": "semver", "status": "affected"}]
        return data

    monkeypatch.setattr(review, "_fetch", fetch)
    d = check("1.5.0", cves=(CVE, "CVE-2026-12346"))
    review.ReviewBatch().review(d)
    assert d.level == "warning" and d.advisory == "affected"
    data = _record()
    data["containers"]["cna"]["affected"][0]["versions"][0]["changes"] = [{}]
    monkeypatch.setattr(review, "_fetch", lambda *args: data)
    d = check()
    review.ReviewBatch().review(d)
    assert d.level == "warning" and d.advisory == "unknown"


def test_updater_keeps_previous_db_on_invalid_feed(tmp_path, monkeypatch):
    import updater
    monkeypatch.setattr(updater, "FEEDS_DIR", tmp_path)
    path = tmp_path / "loldrivers.tsv"
    path.write_bytes(b"old")
    for value in ([], {"error": 404}, [{"KnownVulnerableSamples": [{"SHA256": "bad"}]}]):
        monkeypatch.setattr(updater, "_download", lambda *args, data=value, **kwargs: json.dumps(data))
        assert not updater.update_drivers()
        assert path.read_bytes() == b"old"
    feed = [{"Category": "vulnerable driver", "CVE": CVE, "KnownVulnerableSamples": [
        {"Filename": "example.sys", "FileVersion": "1.4.6", "Authentihash": {"SHA256": SHA}}]}]
    monkeypatch.setattr(updater, "_download", lambda *args, **kwargs: json.dumps(feed))
    assert updater.update_drivers()
    db = drivers.load_db(path)
    assert len(db) and db.by_auth[SHA].version == "1.4.6" and db.by_auth[SHA].cves == (CVE,)



def test_live_feed_structure_and_existing_eight_columns(tmp_path, monkeypatch):
    """Сокращённая структура API, вымышленные файлы и хэши."""
    import updater
    monkeypatch.setattr(updater, "FEEDS_DIR", tmp_path)
    path = tmp_path / "loldrivers.tsv"
    feed = [{"Category": "Vulnerable Driver", "CVEs": [CVE], "CVE": [""],
             "KnownVulnerableSamples": [
                 {"SHA256": SHA, "ResearchEvidence": {
                     "Filename": "Sample.SYS", "Company": "Example", "FileVersion": "1.2 x64 built by: WinDDK",
                     "ProductVersion": "2.0", "CVE": "CVE-2026-12346"}},
                 {"Authentihash": {"SHA256": "f" * 64}, "ResearchEvidence": {
                     "OriginalFilename": "Other.sys", "CompanyName": "Company", "FileVersion": "1, 0, 0, 0"}},
                 {"SHA256": "e" * 64, "ResearchEvidence": None, "FileVersion": "1.0", "Company": "Legacy"}]}]
    monkeypatch.setattr(updater, "_download", lambda *a, **kw: json.dumps(feed))
    path.write_text("# LOLDrivers: sha256\tauthentihash\tcategory\tname\tdescription\nold\n")
    assert updater.drivers_need_refresh() and updater.update_drivers()
    assert not updater.drivers_need_refresh()
    db = drivers.load_db(path)
    entry = db.by_hash[SHA]
    assert (entry.name, entry.company, entry.version) == ("sample.sys", "Example", "1.2 x64 built by: WinDDK")
    assert entry.cves == (CVE, "CVE-2026-12346")
    assert db.by_name["other.sys"][0].company == "Company"
    assert db.by_hash["e" * 64].company == "Legacy"
    path.write_text(drivers.DB_HEADER + "\n" + SHA + "\t\tvulnerable driver\told.sys\tinfo\t\t\t\n")
    assert not updater.drivers_need_refresh()


@pytest.mark.parametrize("text,expected", [
    ("1.2 x64 built by: WinDDK", (1, 2, 0, 0)), ("1.2 x64", (1, 2, 0, 0)),
    ("1, 2, 03, 4 built by: WinDDK", (1, 2, 3, 4)), ("1.2.3.4 (WinBuild.160101.0800)", (1, 2, 3, 4)),
    ("1.2 Dev built by: WinDDK", None), ("1.x x64", None), ("1.2 x64 extra", None),
])
def test_driver_resource_versions(text, expected):
    assert drivers.version_parts(text) == expected


def test_vendor_alias_custom_boundaries_and_mixed_numbering(check, monkeypatch):
    data = _record()
    row = data["containers"]["cna"]["affected"][0]
    row.update(vendor="Wellbia", versions=[{"versionType": "custom", "version": "10.0.10.1",
                                            "lessThanOrEqual": "2023.12.7.7", "status": "affected"}])
    monkeypatch.setattr(review, "_fetch", lambda *a: data)
    for version, status in [("10.0.10.1", "affected"), ("2023.12.7.7", "affected"),
                            ("10.0.11.0", "unknown"), ("2024.1.1.1", "unknown")]:
        d = check(version, ("10.0.10.1", "2023.12.7.7"))
        d.info["CompanyName"] = "Wellbia.com Co., Ltd."
        d.entry.company = "Wellbia"
        assert d.comparison == "unknown"
        review.ReviewBatch().review(d)
        assert d.level == "warning" and d.advisory == status
    d = check("10.0.10.1", ("10.0.10.0",))
    d.entry.company = d.info["CompanyName"] = "Wellbia Labs"
    review.ReviewBatch().review(d)
    assert d.advisory == "unknown"
    row["versions"][0]["lessThan"] = row["versions"][0].pop("lessThanOrEqual")
    assert review._status(row, (2023, 12, 7, 7)) == "unknown"


@pytest.fixture
def windows_case(tmp_path, monkeypatch):
    monkeypatch.setattr(drivers, "_system_root", lambda: str(tmp_path))
    path = tmp_path / "System32" / "drivers" / "sample.sys"
    path.parent.mkdir(parents=True)
    path.write_bytes(SAMPLE)
    version = "10.0.26100.120"
    info = {"ProductName": "Операционная система Microsoft® Windows®", "CompanyName": "Microsoft Corporation",
            "FileVersion": version + " (WinBuild.160101.0800)", "ProductVersion": version}
    monkeypatch.setattr(drivers, "file_info", lambda p: info)
    entry = drivers.DbEntry("vulnerable driver", path.name, "", "10.0.26100.100", "Microsoft", (CVE,))
    db = drivers.Database(by_name={path.name: [entry]})
    d = drivers.check(drivers.Driver(str(path)), db)
    data = _record()
    cna = data["containers"]["cna"]
    cna["providerMetadata"] = {"shortName": "microsoft"}
    row = cna["affected"][0]
    row.update(vendor="Microsoft", product="Windows 11 Version 24H2", platforms=["x64-based Systems"],
               versions=[{"version": "10.0.26100.0", "versionType": "custom",
                          "lessThan": version, "status": "affected"}])
    monkeypatch.setattr(review, "_windows_release", lambda: (
        "windows 11 version 24h2", "x64-based systems", (10, 0, 26100, 120)))
    monkeypatch.setattr(review, "_fetch", lambda *a: data)
    return d, db, row


def test_matching_windows_build_and_architecture(windows_case):
    d, db, row = windows_case
    assert d.comparison == "near"
    review.ReviewBatch().review(d)
    assert d.advisory == "unaffected" and d.level == "clean"
    row["versions"][0]["lessThan"] = "10.0.26100.121"
    review.ReviewBatch().review(d)
    assert d.advisory == "affected" and d.level == "warning"
    other = drivers.DbEntry("vulnerable driver", d.name, "", "10.0.26300.111", "Microsoft", (CVE,))
    db.by_name[d.name].append(other)
    drivers.check(d, db)
    assert d.entry.version == "10.0.26100.100"
    db.by_name[d.name] = [other]
    drivers.check(d, db)
    assert d.comparison == "branch" and "сборк" in d.verdict()


@pytest.mark.parametrize("case", ["platform", "product", "system", "revision", "boundary", "missing", "no_default"])
def test_windows_inconclusive_keeps_warning(windows_case, case, monkeypatch):
    d, db, row = windows_case
    if case == "platform":
        row["platforms"] = ["ARM64-based Systems"]
    elif case == "product":
        row["product"] = "Windows Server 2025"
    elif case == "system":
        monkeypatch.setattr(review, "_windows_release", lambda: (
            "windows 11 version 26h2", "x64-based systems", (10, 0, 26300, 120)))
    elif case == "revision":
        monkeypatch.setattr(review, "_windows_release", lambda: (
            "windows 11 version 24h2", "x64-based systems", (10, 0, 26100, 118)))
    elif case == "boundary":
        row["versions"][0]["lessThan"] = "10.0.26200.120"
    elif case == "missing":
        monkeypatch.setattr(review, "_windows_release", lambda: None)
    else:
        row.pop("defaultStatus")
    review.ReviewBatch().review(d)
    assert d.level == "warning" and d.advisory == "unknown" and "Windows" in d.review


@pytest.fixture
def migration(tmp_path, monkeypatch):
    import updater
    monkeypatch.setattr(updater, "FEEDS_DIR", tmp_path)
    monkeypatch.setattr(updater, "can_update", lambda: True)
    monkeypatch.setattr(updater, "bases_missing", lambda: False)
    monkeypatch.setattr(updater, "update_all", lambda **kwargs: pytest.fail("Запрошены все базы"))
    path = tmp_path / "loldrivers.tsv"
    old = ("# LOLDrivers: sha256\tauthentihash\tcategory\tname\tdescription\n"
           f"{'f' * 64}\t\tvulnerable driver\told.sys\tlegacy\n").encode()
    calls = []

    def download(url, timeout):
        assert url == updater.LOLDRIVERS_URL
        calls.append(url)
        assert path.read_bytes() == old
        if len(calls) == 1:
            raise TimeoutError("offline")
        return json.dumps([{"Category": "vulnerable driver", "CVE": CVE, "KnownVulnerableSamples": [
            {"Filename": "new.sys", "FileVersion": "1.4.6", "SHA256": SHA}]}])

    monkeypatch.setattr(updater, "_download", download)
    assert updater.drivers_need_refresh()
    path.write_bytes(old)
    assert updater.drivers_need_refresh()
    return path, old, calls


def test_service_migrates_drivers_only_and_retries(migration):
    from unittest.mock import Mock
    from service.core import ServiceCore
    import updater
    path, old, calls = migration
    now = 100 * updater.UPDATE_INTERVAL
    config = {"db_last_update": now - 60, "db_partial": now - 60}
    core = SimpleNamespace(_db_lock=threading.Lock(), config=dict(config), log=Mock())
    core._update_due = lambda when: ServiceCore._update_due(core, when)
    core._run_update = Mock(return_value=True)
    with core._db_lock:
        assert ServiceCore.update_bases_if_due(core, now=now) is None
    assert ServiceCore.update_bases_if_due(core, now=now) is False
    assert path.read_bytes() == old and updater.drivers_need_refresh()
    assert ServiceCore.update_bases_if_due(core, now=now+120) is True
    assert not updater.drivers_need_refresh() and core.config == config
    assert ServiceCore.update_bases_if_due(core, now=now+240) is None
    assert len(calls) == 2 and not core._run_update.called
    db = drivers.load_db(path)
    assert set(db.by_hash) == {SHA} and db.by_hash[SHA].cves == (CVE,)
    path.write_bytes(old)
    assert ServiceCore.update_bases_if_due(core, now=now, force=True)
    core._run_update.assert_called_once_with(now)
    assert len(calls) == 2  # полное обновление само скачивает LOLDrivers


def test_gui_migrates_only_without_service(migration, monkeypatch):
    from unittest.mock import Mock
    from mainwindow import databases
    import updater
    path, old, calls = migration
    win = databases.DatabasesMixin()
    win._updating = False
    win.refresh_dashboard = win.add_event = win.statusBar = Mock()
    win.update_finished = Mock()
    win.service = object()
    settings = {"db/last_update": databases.time.time(), "db/partial": 0.0}
    monkeypatch.setattr(databases.cfg, "get", settings.__getitem__)
    monkeypatch.setattr(databases.cfg, "set_", lambda *args: pytest.fail("Сдвинут общий таймер"))
    monkeypatch.setattr(databases.features, "begin", Mock())
    monkeypatch.setattr(databases.features, "end_if_active", Mock())
    monkeypatch.setattr(databases.activity, "record", Mock())
    monkeypatch.setattr(databases, "QTimer", Mock())
    monkeypatch.setattr(databases, "threading", SimpleNamespace(
        Thread=lambda target, args, daemon: SimpleNamespace(start=lambda: target(*args))))
    win.auto_update_check()
    assert not calls
    win.service = None
    win.auto_update_check()
    assert len(calls) == 1 and path.read_bytes() == old
    win._on_update_finished(*win.update_finished.emit.call_args.args)
    assert databases.QTimer.singleShot.called
    win.auto_update_check()
    win._on_update_finished(*win.update_finished.emit.call_args.args)
    win.auto_update_check()
    assert len(calls) == 2 and not win._updating and not updater.drivers_need_refresh()
    assert set(drivers.load_db(path).by_hash) == {SHA}
