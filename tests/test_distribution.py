"""Сборка форка, локальная выдача ZIP и смена сервера. Без компиляции и сети."""
from pathlib import Path
import hashlib
import json
import runpy
import sys
import zipfile

import pytest

import appinfo
import ed25519
import updater
from dev_tools import build_release as build, distribution
from diag import consent, delivery, support, transport

URL = "https://reports.example.org/api/v1/reports/"
PUBLIC_FEEDS = "https://github.com/VovanNBit/StretchBIT_AV"


def private_profile(root):
    private = root / "myav-private"
    private.mkdir()
    (private / "local").mkdir()
    config = {"repository": "https://github.com/owner/releases",
              "feeds_repository": "https://github.com/owner/databases",
              "feeds_public_key": "a"*64, "reports_url": URL}
    (private / "distribution.json").write_text(json.dumps(config), encoding="utf-8")
    for name in distribution.DOCUMENTS:
        (private / name).write_text(name + " " + URL, encoding="utf-8")
        (private / "local" / name).write_text("LOCAL " + name, encoding="utf-8")
    (private / "unrelated.txt").write_text("do not include", encoding="utf-8")
    return private


@pytest.mark.parametrize("mode", ["fork", "online", "local"])
def test_distribution_staging(tmp_path, monkeypatch, mode):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "DIST", tmp_path / "dist" / build.NAME)
    monkeypatch.setattr(build, "ISOLATED", False)
    if mode != "fork":
        private_profile(tmp_path)
    (tmp_path / "LICENSE").write_text("MIT", encoding="utf-8")
    flags = ["--telemetry"] if mode == "local" else []
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--test", "--zip", *flags])
    args = build.parse_args()
    profile = distribution.load(tmp_path, local=args.telemetry)
    archive_key = build.prepare_archive_key(profile.settings, build.Scanner(tmp_path))
    url = URL if mode == "online" else ""
    calls = []

    def simulate(cmd, **kwargs):
        if cmd[1:3] == ["-m", "PyInstaller"]:
            monkeypatch.setattr(sys, "_stretchbit_distribution", {}, raising=False)
            hook = cmd[cmd.index("--distribution-hook") + 1]
            runpy.run_path(hook)
            config = runpy.run_path(appinfo.__file__)
            assert config["ARCHIVE_PUBLIC_KEY"] == ed25519.public_key(archive_key).hex()
            assert config["REPORTS_URL"] == url
            assert config["CUSTOM_LEGAL"] == (mode != "fork")
            if mode != "fork":
                assert config["REPO_URL"].endswith("/owner/releases")
                assert config["FEEDS_REPO"].endswith("/owner/databases")
                assert config["FEEDS_PUBLIC_KEY"] == "a" * 64
            else:
                assert not config["RELEASES_URL"]
                assert config["FEEDS_REPO"] == PUBLIC_FEEDS
                assert config["FEEDS_PUBLIC_KEY"] == updater.FEEDS_PUBLIC_KEY
            return
        if str(cmd[0]).endswith("csc.exe"):
            Path(next(arg[5:] for arg in cmd if arg.startswith("/out:"))).write_bytes(b"launcher")
            return
        calls.append(cmd)

    monkeypatch.setattr(build.subprocess, "run", simulate)
    monkeypatch.setattr(build, "find_iscc", lambda: "ISCC.exe")
    folder = build.run_pyinstaller("test", profile)
    app = folder / "app"
    app.mkdir(parents=True)
    (folder / "StretchBIT.exe").write_bytes(b"test")
    monkeypatch.setattr(build.Scanner, "_pyinstaller", lambda self, path: None)
    (tmp_path / "installer.iss").write_bytes(b"test")
    (tmp_path / "ui/assets").mkdir(parents=True)
    (tmp_path / "ui/assets/icon.ico").write_bytes(b"icon")
    (app / "LICENSE").write_text("MIT", encoding="utf-8")
    profile.install_documents(app)
    build.make_editions(folder, ("test",))
    build.make_installer(folder, "test", url)
    shown = (tmp_path / "build/installer-legal-test.txt").read_text(encoding="utf-8-sig")
    assert f"/DLegalRevision={hashlib.sha256(shown.encode()).hexdigest()}" in calls[0]
    assert ("/DReportsHost=reports.example.org" in calls[0]) == (mode == "online")
    assert (URL in shown) == (mode == "online")
    assert ("LOCAL" in shown) == (mode == "local")
    with zipfile.ZipFile(build.make_zip(folder, archive_key=archive_key)) as z:
        assert not any("myav-private" in n or n.endswith((".json.tmp", "distribution.json", "unrelated.txt"))
                       for n in z.namelist())
        for name in distribution.DOCUMENTS:
            outer = folder.name + "/package/" + name
            if mode == "fork":
                assert outer not in z.namelist()
                assert shown == "MIT"
            else:
                assert z.read(outer) == z.read(folder.name + "/package/app/docs/" + name)


@pytest.mark.parametrize("bad", [
    {"reports_url": "http://reports.example.org/api/v1/reports/"},
    {"reports_url": "https://user:password@reports.example.org/api/v1/reports/"},
    {"reports_url": URL + "?token=x"}, {"repository": "https://github.com.example.org/user/repo"},
    {"feeds_repository": "https://github.com/owner/db"}, {"feeds_public_key": "a"*64},
    {"feeds_repository": "https://github.com/owner/db", "feeds_public_key": "z"*64},
    {"secret": "never"}, {"reports_url": URL},
    {"restrict_self_decompile": "false"}, {"restrict_self_decompile": 1},
])
def test_invalid_profile_does_not_build(tmp_path, bad):
    private = private_profile(tmp_path)
    (private / "distribution.json").write_text(json.dumps(bad), encoding="utf-8")
    (private / "PRIVACY.txt").write_text("other server", encoding="utf-8")
    with pytest.raises(ValueError):
        distribution.load(tmp_path)


@pytest.mark.parametrize("local", [True, False])
def test_self_restriction_is_private_opt_in(tmp_path, monkeypatch, local):
    private = private_profile(tmp_path)
    path = private / "distribution.json"
    for enabled in (False, True):
        path.write_text(json.dumps({"restrict_self_decompile": True} if enabled else {}), encoding="utf-8")
        profile = distribution.load(tmp_path, local=local)
        monkeypatch.setattr(sys, "_stretchbit_distribution", profile.settings, raising=False)
        assert runpy.run_path(appinfo.__file__)["RESTRICT_SELF_DECOMPILE"] is enabled
    assert not appinfo.RESTRICT_SELF_DECOMPILE


def test_fork_never_contacts_previous_recipient(monkeypatch):
    from mainwindow.databases import DatabasesMixin
    assert not appinfo.REPO_URL and not support.SENDING_AVAILABLE and not transport.REPORTS_URL
    monkeypatch.setattr(transport.http.client, "HTTPSConnection", lambda *a, **kw: pytest.fail("network"))
    monkeypatch.setattr(delivery, "_read", lambda *a: pytest.fail("old queue"))
    delivery.start(None)
    delivery.process()
    with pytest.raises(transport.DeliveryError):
        transport.register({}, {}, lambda: True)
    assert updater.mirror_base() == "https://raw.githubusercontent.com/VovanNBit/StretchBIT_AV/refs/heads/feeds/"
    assert len(bytes.fromhex(updater.FEEDS_PUBLIC_KEY)) == 32
    DatabasesMixin.check_release(None)


def test_public_mirror_rejects_unsigned_manifest(monkeypatch):
    requests = []

    def download(url, **kwargs):
        requests.append(url)
        return json.dumps({"version": updater.MIRROR_MANIFEST_VERSION, "files": {}}).encode()

    monkeypatch.setattr(updater, "_manifest_cache", {})
    monkeypatch.setattr(updater, "_download", download)
    with pytest.raises(updater.MirrorError, match="не подписан"):
        updater.mirror_file("malwarebazaar")
    assert requests == [updater.mirror_base() + "manifest.json"]


@pytest.mark.parametrize("local", [False, True])
def test_empty_mirror_settings_use_public_pair_even_with_custom_releases(tmp_path, monkeypatch, local):
    private = private_profile(tmp_path)
    path = private / "distribution.json"
    cfg = json.loads(path.read_text(encoding="utf-8"))
    cfg.update(feeds_repository="", feeds_public_key="")
    path.write_text(json.dumps(cfg), encoding="utf-8")
    profile = distribution.load(tmp_path, local=local)
    monkeypatch.setattr(sys, "_stretchbit_distribution", profile.settings, raising=False)
    config = runpy.run_path(appinfo.__file__)
    assert config["REPO_URL"] == cfg["repository"]
    assert config["FEEDS_REPO"] == PUBLIC_FEEDS
    assert config["FEEDS_PUBLIC_KEY"] == updater.FEEDS_PUBLIC_KEY
    assert config["REPORTS_URL"] == ("" if local else URL)


def test_local_api_key_not_packaged(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    source = tmp_path / "signatures"
    source.mkdir()
    for name in build.RELEASE_SIGNATURES:
        (source / name).write_text("{}", encoding="utf-8")
    key = source / ".abusech_key"
    key.write_text("file-test-key\n", encoding="utf-8")
    monkeypatch.setattr(updater, "KEY_FILE", key)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    assert updater._get_key() == "file-test-key"
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "env-test-key")
    assert updater._get_key() == "env-test-key"
    app = tmp_path / "app"
    build.copy_signatures(app)
    assert not (app / "signatures" / key.name).exists()
    assert key.is_file()


def test_consent_queue_and_token_are_bound_to_recipient(tmp_path, monkeypatch):
    other = URL.replace("reports.", "new.")
    for name in ("EULA_FILE", "PRIVACY_FILE"):
        document = tmp_path / name
        document.write_text(URL + "\n" + other, encoding="utf-8")
        monkeypatch.setattr(consent, name, document)
    for address in (URL, other):
        monkeypatch.setattr(appinfo, "REPORTS_URL", address)
        monkeypatch.setattr(support, "REPORTS_URL", address)
        current = (consent.revision(), delivery._folder(), delivery._purpose("client"))
        if address == URL:
            previous = current
        else:
            assert all(a != b for a, b in zip(previous, current, strict=True))


def test_local_report_access_checked_after_file_dialog(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog
    from ui import diagnostic_report
    checks = iter([True, False])
    monkeypatch.setattr(diagnostic_report, "choose", lambda parent: {"expanded": True})
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(tmp_path / "out.zip"), ""))
    monkeypatch.setattr(diagnostic_report, "collect", lambda *args: pytest.fail("Expired"))
    diagnostic_report.save_local(None, lambda: next(checks))
    assert not list(tmp_path.iterdir())


def test_empty_endpoint_never_uses_network_documents(tmp_path):
    private = private_profile(tmp_path)
    (private / "distribution.json").write_text("{}", encoding="utf-8")
    profile = distribution.load(tmp_path)
    assert not profile.settings.get("reports_url")
    assert all(data.startswith(b"LOCAL ") for data in profile.documents.values())


def test_missing_document_stops_online_build(tmp_path):
    private = private_profile(tmp_path)
    (private / "PRIVACY.txt").unlink()
    with pytest.raises(FileNotFoundError):
        distribution.load(tmp_path)


def test_published_template_is_local_until_completed(tmp_path, monkeypatch):
    import shutil
    sample = build.ROOT / "docs" / "templates"
    private = tmp_path / "myav-private"
    shutil.copytree(sample, private)
    assert {p.name for p in private.iterdir()} == {"distribution.json", "EULA.txt", "PRIVACY.txt"}
    profile = distribution.load(tmp_path)
    assert not profile.settings["reports_url"] and not profile.documents
    monkeypatch.setattr(sys, "_stretchbit_distribution", profile.settings, raising=False)
    config = runpy.run_path(appinfo.__file__)
    assert not config["REPORTS_URL"] and not config["RELEASES_URL"]
    assert config["FEEDS_REPO"] == PUBLIC_FEEDS
    assert config["FEEDS_PUBLIC_KEY"] == updater.FEEDS_PUBLIC_KEY
    cfg = private / "distribution.json"
    cfg.write_text(json.dumps({"reports_url": URL}), encoding="utf-8")
    for name in distribution.DOCUMENTS:
        with (private / name).open("a", encoding="utf-8") as stream:
            stream.write(URL)
    with pytest.raises(ValueError, match="шаблона"):
        distribution.load(tmp_path)
    assert not distribution.load(tmp_path, local=True).documents
