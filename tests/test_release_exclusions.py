"""Общие и личные исключения; кэш вердиктов и YARA на «неудобных» файлах;
DNS, заданный в Windows, в конфигурации sing-box."""
import json
import os
import sys
from types import SimpleNamespace

import pytest

from recovery import journal


def _journal(tmp_path, monkeypatch):
    monkeypatch.setattr(journal, "JOURNAL_DIR", tmp_path)
    monkeypatch.setattr(journal, "JOURNAL_FILE", tmp_path / "actions.jsonl")


def test_verdict_cache_skips_huge_mtime(tmp_path, monkeypatch):
    from scanner import verdict_cache
    monkeypatch.setattr(verdict_cache, "CACHE_FILE", tmp_path / "v.sqlite")
    monkeypatch.setattr(verdict_cache, "_conn", None)
    st = SimpleNamespace(st_size=10, st_mtime_ns=2 ** 70)   # дата за пределами int64
    verdict_cache.put(tmp_path / "a.exe", st, "v1", "ab", None)
    verdict_cache.flush()                                    # без OverflowError
    assert verdict_cache.get(tmp_path / "a.exe", st, "v1") is None


def test_yara_matches_cyrillic_path(tmp_path):
    import yara
    from scanner.yara_engine import match_details
    rules = yara.compile(source='rule T { strings: $a = "MARKER" condition: $a }')
    path = tmp_path / "Русы не против Ящерок.url"
    path.write_bytes(b"xx MARKER xx")
    assert [m.rule for m in match_details(rules, path, raw=True)] == ["T"]


def test_source_writes_release_overrides(tmp_path, monkeypatch):
    from scanner import overrides
    _journal(tmp_path, monkeypatch)
    monkeypatch.setattr(overrides, "OVERRIDES_FILE", tmp_path / "overrides.json")
    overrides.write_file(overrides.OVERRIDES_FILE, {"hashes": {"aa" * 32: {}}})
    profile = os.environ.get("USERPROFILE", r"C:\Users\x")
    assert overrides.exclude_file("bb" * 32, profile + r"\tool.exe", ["yara"])
    release = json.loads(overrides.RELEASE_FILE.read_text(encoding="utf-8"))
    assert release["files"]["bb" * 32]["path"] == r"%USERPROFILE%\tool.exe"  # без имени
    assert overrides.hash_ignored("aa" * 32)                 # локальный файл тоже читается
    assert overrides.file_excluded("bb" * 32, "yara")
    assert overrides.include_file("bb" * 32)
    assert not overrides.file_excluded("bb" * 32, "yara")


def test_network_exclusions_go_to_release(tmp_path, monkeypatch):
    from scanner import exclusions
    monkeypatch.setattr(exclusions, "EXCLUSIONS_FILE", tmp_path / "exclusions.json")
    monkeypatch.setattr(exclusions, "RELEASE_FILE", tmp_path / "release_exclusions.json")
    key = exclusions.program_key(r"C:\x\App.exe", "Example Ltd")
    assert key == "app.exe|pub:Example Ltd"
    exclusions.add("network", key, "App.exe", r"C:\x\App.exe")
    release = json.loads(exclusions.RELEASE_FILE.read_text(encoding="utf-8"))
    assert key in release["network"]                         # тестовая версия → релиз
    assert key in exclusions.load()["network"]
    assert exclusions.remove("network", key)
    assert key not in exclusions.load().get("network", {})


def test_singbox_uses_windows_dns_by_family():
    from vpn import singbox
    win = {"v4": ["8.8.8.8"], "v6": ["2001:4860:4860::8888"]}
    cfg = singbox.build_config(10808, r"C:\x\xray.exe", "prefer_ipv6", windows_dns=win)
    rules = {r["query_type"][0]: r["server"] for r in cfg["dns"]["rules"]}
    assert rules == {"A": "dns-win4", "AAAA": "dns-win6"}
    assert cfg["dns"]["final"] == "dns-remote"
    only4 = singbox.build_config(10808, r"C:\x\xray.exe", "ipv4", windows_dns=win)
    assert [r["server"] for r in only4["dns"]["rules"]] == ["dns-win4"]  # IPv6 закрыт
    assert "rules" not in singbox.build_config(10808, r"C:\x\xray.exe")["dns"]


def test_scans_skip_decoys(tmp_path, monkeypatch):
    """Проверка дисков и защита файлов не читают ловушки; занятый файл — не изменение."""
    from analyzer import fileops
    from scanner import fullscan
    from toolbox import decoys
    import threading
    docs = tmp_path / "docs"
    docs.mkdir()
    monkeypatch.setattr(decoys, "MANIFEST", tmp_path / "decoys.json")
    monkeypatch.setattr(decoys, "default_folders", lambda: [docs])
    decoys.ensure()
    trap, = decoys.decoy_dirs()
    assert all(decoys.is_decoy(p) for p in decoys.load_manifest())
    extra = trap / "b.exe"
    extra.write_bytes(b"MZ" * 1000)
    assert not decoys.is_decoy(extra)
    files, *_ = fileops.folder_files(str(docs), 10 ** 6)
    assert files == [str(extra)]
    assert list(fullscan.walk(str(docs), fullscan.Stats(), threading.Event())) == [str(extra)]
    decoys.remove_all()
    assert list(trap.iterdir()) == [extra]
    calls = []

    def busy(path):
        calls.append(path)
        if len(calls) < 3:
            raise PermissionError(32, "занят")
        return "sha"
    monkeypatch.setattr(decoys, "_sha", busy)
    monkeypatch.setattr(decoys, "LOCK_WAIT", 0)
    assert decoys.changed_files({str(trap / "a.txt"): "sha"}) == []


def test_watchdog_ignores_reads():
    """Защита и ловушки не получают событий от чтения файлов (время доступа, атрибуты)."""
    from watchdog.observers import winapi
    from scanner import watchflags
    before = winapi.WATCHDOG_FILE_NOTIFY_FLAGS
    watcher = watchflags.content_observer()
    assert winapi.WATCHDOG_FILE_NOTIFY_FLAGS == before
    assert watcher is not None
    assert not watchflags.CONTENT_FLAGS & 0x20   # FILE_NOTIFY_CHANGE_LAST_ACCESS
    assert watchflags.CONTENT_FLAGS & 0x10       # запись остаётся


def test_vpn_builtin_rules_listed():
    from vpn import routing
    from vpn.window import builtin_rules
    rules = builtin_rules()
    assert any("geoip:private" in line for line in rules["rules_direct"])
    if routing.active().route_ru:
        assert "geosite:category-ru" in rules["rules_direct"]


def test_only_project_test_edits_shared_lists(tmp_path, monkeypatch):
    from diag import edition
    project = edition._developer_project()
    assert project == edition.DATA_ROOT and edition.edits_project()
    for script in ("gui.py", "dev_tools/dev_gui.py"):
        monkeypatch.setattr(sys, "argv", [str(project / script)])
        assert edition._developer_project() == project
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(edition, "_edition", edition.TEST)
    (tmp_path / "dev_tools").mkdir()
    for name in ("dev_tools/dev_gui.py", "dev_tools/build_release.py"):
        (tmp_path / name).touch()

    def launch(folder):
        app = folder / "app"
        app.mkdir(parents=True)
        monkeypatch.setattr(sys, "_MEIPASS", str(app), raising=False)
        monkeypatch.setattr(sys, "executable", str(folder / "StretchBIT.exe"))
        return app

    folder = tmp_path / "dist" / "StretchBIT-test"
    app = launch(folder)
    assert edition._developer_project() is None  # ZIP даже в одноимённой папке
    (folder / edition.DIST_MARKER).touch()
    assert edition._developer_project() == tmp_path
    builder = tmp_path / "dev_tools/build_release.py"
    old_builder = tmp_path / "build_release.py"
    builder.rename(old_builder)
    assert edition._developer_project() is None
    old_builder.rename(builder)
    monkeypatch.setattr(edition, "_edition", edition.RELEASE)
    assert edition._developer_project() is None
    monkeypatch.setattr(edition, "_edition", edition.TEST)
    (app / "install-mode.json").write_text('{"installed_with_service":true}')
    assert edition._developer_project() is None
    for subfolder in ("Program Files", "unpacked", "dist/isolated"):
        app = launch(tmp_path / subfolder / "StretchBIT-test")
        (app.parent / edition.DIST_MARKER).touch()
        assert edition._developer_project() is None


@pytest.mark.parametrize("edition_name", ["test", "release"])
def test_distributed_edits_never_rewrite_shared_data(tmp_path, monkeypatch, edition_name):
    from diag import edition
    from scanner import exclusions, overrides
    _journal(tmp_path, monkeypatch)
    monkeypatch.setattr(exclusions, "EXCLUSIONS_FILE", tmp_path / "exclusions.json")
    monkeypatch.setattr(exclusions, "RELEASE_FILE", tmp_path / "release_exclusions.json")
    monkeypatch.setattr(overrides, "OVERRIDES_FILE", tmp_path / "overrides.json")
    digest = "bc" * 32
    exclusions.add("network", "shared", "Example.exe")
    exclusions.add("drivers", digest, "Example.sys")
    assert overrides.exclude_file(digest, "sample", ["yara"])
    assert overrides.disable_rule("shared")
    record = next(r for r in journal.read_all() if r["op"] == "fp_rule_enable")
    original = [p.read_bytes() for p in (exclusions.RELEASE_FILE, overrides.RELEASE_FILE)]
    monkeypatch.setattr(edition, "_edition", edition_name)
    monkeypatch.setattr(edition, "_PROJECT", None)
    with pytest.raises(PermissionError):
        overrides.exclude_sha256("aa" * 32)
    assert not exclusions.remove("network", "shared")
    assert not exclusions.remove("drivers", digest)
    assert not overrides.enable_rule("shared")
    assert not overrides.include_file(digest)
    assert overrides.disable_rule("shared")
    with pytest.raises(ValueError, match="в той копии"):
        journal.undo(record["id"])
    assert overrides.enable_rule("shared") and overrides.rule_disabled("shared")
    assert overrides.exclude_file(digest, "sample", ["hash"])
    assert overrides.read_file(overrides.OVERRIDES_FILE)["files"][digest]["layers"] == ["hash"]
    assert overrides.file_excluded(digest, "hash") and overrides.file_excluded(digest, "yara")
    assert overrides.include_file(digest) and overrides.file_excluded(digest, "yara")
    for category in ("drivers", "network"):
        exclusions.add(category, "personal", "personal")
        assert "personal" in exclusions.load()[category]
        assert exclusions.remove(category, "personal")
    assert not any(row["editable"] for row in exclusions.items())
    assert original == [p.read_bytes() for p in (exclusions.RELEASE_FILE, overrides.RELEASE_FILE)]


def test_project_does_not_promote_private_layers(tmp_path, monkeypatch):
    from scanner import overrides
    _journal(tmp_path, monkeypatch)
    monkeypatch.setattr(overrides, "OVERRIDES_FILE", tmp_path / "personal.json")
    digest = "ab" * 32
    overrides.write_file(overrides.OVERRIDES_FILE, {"files": {digest: {"layers": ["hash"]}}})
    assert overrides.exclude_file(digest, "sample", ["yara"])
    assert overrides.read_file(overrides.RELEASE_FILE)["files"][digest]["layers"] == ["yara"]
    assert overrides.include_file(digest)
    assert overrides.file_excluded(digest, "hash")


def test_ui_edits_only_active_scope(tmp_path, monkeypatch):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QMessageBox
    from analyzer.fpwindow import FalsePositiveWindow
    from diag import edition
    from scanner import drivers, exclusions, overrides
    from ui.exclusions_page import ExclusionsPage
    app = QApplication.instance() or QApplication([])
    _journal(tmp_path, monkeypatch)
    monkeypatch.setattr(exclusions, "EXCLUSIONS_FILE", tmp_path / "exclusions.json")
    monkeypatch.setattr(exclusions, "RELEASE_FILE", tmp_path / "release_exclusions.json")
    monkeypatch.setattr(overrides, "OVERRIDES_FILE", tmp_path / "personal.json")
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    digest = "f1" * 32
    exclusions.add("drivers", digest, "sample.sys")
    shared = FalsePositiveWindow()
    shared.sha256_edit.setText(digest)
    shared.sha256_button.click()
    assert shared.excluded.topLevelItemCount() == 1
    assert overrides.file_excluded(digest, "yara")
    monkeypatch.setattr(edition, "_PROJECT", None)
    packaged = FalsePositiveWindow()
    assert packaged.sha256_button.isHidden() and packaged.sha256_edit.isHidden()
    assert packaged.excluded.topLevelItemCount() == 0
    page = ExclusionsPage()
    row = page.trees["Драйверы"].topLevelItem(0)
    assert not row.flags() & Qt.ItemFlag.ItemIsSelectable
    driver = SimpleNamespace(sha256=digest, excluded=True)
    drivers.include(driver)
    assert driver.excluded
    assert app
