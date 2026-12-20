"""Сведения о программе одним .zip (diag/bundle.py) и их разбор (dev_tools/diagnostics/import_reports.py)."""
import json
import os
import zipfile

import pytest

from diag import bundle, edition, features
from dev_tools.diagnostics import import_reports


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Свои logs/ и reports/feedback/ во временной папке: настоящие журналы не трогаем."""
    logs, feedback = tmp_path / "logs", tmp_path / "reports" / "feedback"
    logs.mkdir()
    feedback.mkdir(parents=True)
    user = os.environ.get("USERNAME", "someone")
    (logs / "app.log").write_text(f"старт из C:\\Users\\{user}\\Desktop\n", encoding="utf-8")
    (logs / "crash.log").write_text("Traceback ...\n", encoding="utf-8")
    (feedback / "comments.jsonl").write_text(
        json.dumps({"feature": "scan.file", "text": "не работает"}, ensure_ascii=False) + "\n",
        encoding="utf-8")
    (feedback / "20261109-120000_scan.png").write_bytes(b"\x89PNG fake")
    monkeypatch.setattr(bundle, "LOGS", logs)
    monkeypatch.setattr(bundle, "SERVICE_LOGS", tmp_path / "program" / "logs")
    monkeypatch.setattr(bundle, "FEEDBACK", feedback)
    monkeypatch.setattr(bundle, "_snapshot", lambda: "снимок\n")
    monkeypatch.setattr(bundle, "service_state", lambda: {"state": 2, "pid": 123, "exit_code": 0})
    monkeypatch.setattr(bundle, "windows_info", lambda: {
        "caption": "Майкрософт Windows 11 Pro", "display_version": "26H2", "build": "26300",
        "ubr": 9711, "arch": "64-bit"})
    monkeypatch.setattr(features, "baseline", lambda: {"scan.file": {
        "verified_at": "2026-11-08 19:00", "version": "1.0.0-beta"}})
    monkeypatch.setattr(features, "runs", lambda: {"scan.file": {"ok": True, "time": 0,
                                                                  "duration": 1.5}})
    return tmp_path, user


def _names(path):
    with zipfile.ZipFile(path) as z:
        return set(z.namelist())


def test_test_edition_has_feedback_and_statuses(sandbox, monkeypatch):
    tmp, user = sandbox
    monkeypatch.setattr(edition, "_edition", edition.TEST)
    out = tmp / "out" / "info.zip"
    manifest = bundle.collect(out)
    names = _names(out)
    assert {"manifest.json", "snapshot.txt", "logs/app.log", "logs/crash.log",
            "feedback/comments.jsonl", "features/status.json",
            "features/status.txt"} <= names
    # снимки экрана не обезличиваются — по умолчанию в архив не входят
    assert "feedback/20261109-120000_scan.png" not in names
    assert manifest["edition"] == "test" and manifest["files"]["feedback"] == 1
    with zipfile.ZipFile(out) as z:
        log = z.read("logs/app.log").decode("utf-8")
        status = json.loads(z.read("features/status.json"))
    assert f"\\{user}\\" not in log and "Desktop" not in log      # пути скрыты
    assert next(s for s in status if s["id"] == "scan.file")["state"] == "verified"
    assert not out.with_name("info.zip.part").exists()


def test_test_edition_screenshots_opt_in(sandbox, monkeypatch):
    """Снимки экрана попадают в архив только явно: include_screenshots=True."""
    tmp, _ = sandbox
    monkeypatch.setattr(edition, "_edition", edition.TEST)
    out = tmp / "info.zip"
    manifest = bundle.collect(out, include_screenshots=True)
    names = _names(out)
    assert "feedback/20261109-120000_scan.png" in names
    assert manifest["files"]["feedback"] == 2


def test_release_edition_without_feedback(sandbox, monkeypatch):
    tmp, _ = sandbox
    monkeypatch.setattr(edition, "_edition", edition.RELEASE)
    out = tmp / "info.zip"
    bundle.collect(out)
    names = _names(out)
    assert "logs/app.log" in names
    assert not any(n.startswith(("feedback/", "features/")) for n in names)


def test_import_sorted_by_windows_and_time(sandbox, monkeypatch):
    tmp, _ = sandbox
    monkeypatch.setattr(edition, "_edition", edition.TEST)
    archive = tmp / "info.zip"
    bundle.collect(archive)
    dest = tmp / "user_reports"
    first = import_reports.import_zip(archive, dest, now=1_794_000_000)
    second = import_reports.import_zip(archive, dest, now=1_794_000_000)   # та же секунда
    assert first.parent == dest / "Windows 11 Pro 26H2 (26300.9711)"
    assert second != first and second.parent == first.parent
    assert (first / "logs" / "app.log").is_file()
    assert (first / "feedback" / "comments.jsonl").is_file()
    assert "комментариев: 1" in import_reports.summary(first)


def test_import_rejects_escape_and_foreign_zip(tmp_path):
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("manifest.json", json.dumps({"windows": {"caption": "Windows 10", "build": "19045"}}))
        z.writestr("../evil.txt", "x")
    target = import_reports.import_zip(bad, tmp_path / "dest")
    assert not (tmp_path / "dest" / "evil.txt").exists() and not (tmp_path / "evil.txt").exists()
    assert target.parent.name == "Windows 10 (19045)"
    other = tmp_path / "other.zip"
    with zipfile.ZipFile(other, "w") as z:
        z.writestr("readme.txt", "x")
    with pytest.raises(ValueError):
        import_reports.import_zip(other, tmp_path / "dest")


def test_import_rejects_zip_bomb_and_leaves_no_temp(tmp_path):
    """Очень сжимаемый файл (zip-бомба) отклоняется по коэффициенту сжатия; временная
    папка не остаётся."""
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({"windows": {"caption": "Windows 10",
                                                            "build": "19045"}}))
        z.writestr("logs/bomb.txt", b"\x00" * (5 * 1024 * 1024))  # 5 МБ нулей — ratio ~1000
    dest = tmp_path / "dest"
    with pytest.raises(ValueError):
        import_reports.import_zip(bomb, dest)
    # временная папка удалена: осталась только пустая папка Windows (без target и temp)
    parent = dest / "Windows 10 (19045)"
    assert not parent.exists() or not any(parent.iterdir())


def test_service_logs_in_bundle(sandbox, monkeypatch):
    """Окно без прав пишет журналы в %LOCALAPPDATA%, служба — в папку программы: в архив
    сведений попадают оба (иначе причину сбоя службы не узнать)."""
    tmp, user = sandbox
    service_logs = tmp / "program" / "logs"
    service_logs.mkdir(parents=True)
    (service_logs / "service.log").write_text(f"Базы: из C:\\Users\\{user}\\x\n",
                                              encoding="utf-8")
    (service_logs / "service-stdout.log").write_text("VirusShare: ошибка\n", encoding="utf-8")
    (service_logs / "yara_errors.log").write_text("не служба\n", encoding="utf-8")
    monkeypatch.setattr(edition, "_edition", edition.RELEASE)
    out = tmp / "info.zip"
    manifest = bundle.collect(out)
    names = _names(out)
    assert {"service-logs/service.log", "service-logs/service-stdout.log"} <= names
    assert "service-logs/yara_errors.log" not in names and manifest["files"]["service-logs"] == 2
    with zipfile.ZipFile(out) as z:
        log = z.read("service-logs/service.log").decode("utf-8")
    assert f"\\{user}\\" not in log and "C:\\Users\\" not in log


@pytest.mark.parametrize("kind", [edition.TEST, edition.RELEASE])
def test_expanded_export_in_both_editions(sandbox, monkeypatch, kind):
    tmp, user = sandbox
    monkeypatch.setattr(edition, "_edition", kind)
    logs = bundle.LOGS
    (logs / "app.log.1").write_text(f"C:\\Users\\{user}\\private\\secret.txt", encoding="utf-8")
    (logs / "vpn-client.log").write_text("VPN log", encoding="utf-8")
    (logs / "profiles.json").write_text("sensitive", encoding="utf-8")
    (logs / "dump.dmp").write_bytes(b"memory")
    (logs / "app.log.exe").write_bytes(b"not text")
    (logs / "screen.png").write_bytes(b"screen")
    out = tmp / "info.zip"
    manifest = bundle.collect(out, developer=True)
    names = _names(out)
    assert {"logs/crash.log", "logs/app.log.1", "features/status.json",
            "feedback/comments.jsonl"} <= names
    assert not names & {"logs/vpn-client.log", "logs/profiles.json", "logs/dump.dmp",
                        "logs/app.log.exe", "logs/screen.png"}
    with zipfile.ZipFile(out) as z:
        assert b"private" not in z.read("logs/app.log.1")
    assert manifest["service"]["state"] == 2 and manifest["sending"] is False
    bundle.collect(out, developer=True, include_vpn=True, include_screenshots=True)
    assert {"logs/vpn-client.log", "logs/screen.png", "feedback/20261109-120000_scan.png"} <= _names(out)
    assert "logs/profiles.json" not in _names(out)


def test_limits_and_failure_preserve_old_archive(sandbox, monkeypatch):
    tmp, _ = sandbox
    monkeypatch.setattr(bundle, "MAX_FILES", 1)
    out = tmp / "info.zip"
    assert bundle.collect(out, developer=True)["limited"]
    original = out.read_bytes()
    def fail():
        raise RuntimeError("fixture")
    monkeypatch.setattr(bundle, "_snapshot", fail)
    with pytest.raises(RuntimeError):
        bundle.collect(out, developer=True)
    assert out.read_bytes() == original and not list(tmp.glob("sbit-debug-*.part"))


def test_reparse_log_refused(sandbox, monkeypatch):
    tmp, _ = sandbox
    import privatefiles
    check = privatefiles._check_path
    def refuse(path):
        if path.name == "crash.log":
            raise OSError("reparse fixture")
        return check(path)
    monkeypatch.setattr(privatefiles, "_check_path", refuse)
    out = tmp / "info.zip"
    bundle.collect(out, developer=True)
    assert "logs/crash.log" not in _names(out)


@pytest.mark.parametrize("expanded", [False, True])
def test_shared_ui_collect_route(tmp_path, monkeypatch, expanded):
    from diag import support
    from ui import diagnostic_report
    calls = []
    monkeypatch.setattr(bundle, "collect", lambda *a, **kw: calls.append(("expanded", kw)))
    monkeypatch.setattr(support, "collect", lambda *a, **kw: calls.append(("minimal", kw)))
    diagnostic_report.collect(tmp_path / "fixture.zip",
                              {"expanded": expanded, "include_vpn": False, "include_screenshots": False})
    assert calls[0][0] == ("expanded" if expanded else "minimal")
    if expanded:
        assert calls[0][1] == {"developer": True, "include_vpn": False, "include_screenshots": False}
