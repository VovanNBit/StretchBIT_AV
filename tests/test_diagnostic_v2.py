"""Регрессии на синтетических событиях. Без сети, служб и системного Планировщика."""
import io
import json
import logging
import urllib.error
import zipfile
from unittest.mock import Mock

import pytest

import feedstate as fs
import updater
from diag import core_status, events, support


def test_record_redacted_again_on_export():
    logger = logging.getLogger("sbit.updater")
    raw = logger.makeRecord("sbit.updater", logging.ERROR, "", 0, "SECRET", (), None,
                            extra=events.extra("DB_DOWNLOAD_TIMEOUT", reason="timeout", source="virusshare",
                                               list=517, attempt=3, screen="debug", path="SECRET"))
    item = support.summary(raw)
    item.update(channel="SECRET", operation="SECRET", http=True, last=1, count=0)
    blob, meta = support.archive("essential", [item])
    assert meta["schema"] == 3 and meta["installation"] == "source"
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        row = json.loads(archive.read("events.jsonl"))
    assert row["reason"] == "timeout" and row["list"] == 517 and row["attempt"] == 3
    assert not set(row).intersection(("screen", "last", "count", "channel", "http", "operation"))
    assert "SECRET" not in str(row)
    assert support.valid_record(item)["screen"] == "debug"
    assert "source" not in support.valid_record(item, "vpn")


def test_priority_and_pairing():
    warning = dict(level="WARNING", time=100, event="CORE_CONNECTION_TIMEOUT")
    raw = [dict(level="DEBUG", time=i) for i in range(1210)]
    raw += [warning, dict(warning, time=200, attempt=2), dict(warning, time=510),
            dict(warning, time=520, event="GUI_FREEZE", line=10),
            dict(level="CRITICAL", time=521),
            dict(warning, time=530, event="GUI_RECOVERED", duration_ms=10000)]
    sent, pending = events.partition(raw, kind="extra")
    assert len(sent) == 1200 and len(pending) == 14
    assert all(row["level"] == "DEBUG" for row in pending)
    merged = [row for row in sent if row["level"] == "WARNING"]
    assert merged[0]["count"] == 2 and merged[0]["last"] == 200 and merged[0]["attempt"] == 2
    assert merged[2]["line"] == 10 and merged[2]["last"] == 530 and merged[2]["time"] == 520
    assert raw[1210] == warning and "count" not in warning


def test_exit_needs_matching_pid_and_fault(tmp_path):
    log = tmp_path / "crash.log"
    marker = "--- сторож 2026-12-29 12:00:00: PID=7 exit=3221225477\n"
    log.write_text(marker, encoding="utf-8")
    assert events.exit_event(log, 8, 999) is None
    assert events.exit_event(log, 7, 999)["event"] == "PROCESS_UNEXPECTED_EXIT"
    log.write_text("--- запуск 2026-12-29 11:00:00 PID 7 role=gui\nWindows fatal exception: access violation\n"
                   + marker, encoding="utf-8")
    assert events.exit_event(log, 7, 999)["event"] == "PROCESS_NATIVE_ERROR"


def test_core_recovery_does_not_expose_details(monkeypatch):
    log = Mock()
    monkeypatch.setattr(core_status, "_state", dict(attempts=0, busy=""))
    monkeypatch.setattr(core_status, "inspect_async", Mock())
    monkeypatch.setattr(events, "emit", log)
    core_status.failed("identity")
    core_status.deferred("secret")
    core_status.link(True)
    assert [call.args[1] for call in log.call_args_list] == [
        "CORE_IDENTITY_FAILED", "CORE_BUSY", "CORE_CONNECTION_RESTORED"]
    assert "secret" not in str(log.call_args_list)
    assert core_status.snapshot()["attempts"] == 0


def test_retry_schedule_resumes_only_failed_sources(monkeypatch):
    now = [1000]
    monkeypatch.setattr(fs.time, "time", lambda: now[0])
    data = {}
    for cycle, delay in enumerate((900, 1800, 3600, 14400, 14400)):
        with fs.run(data, only=True) as data:
            assert fs.wanted("elastic") and fs.wanted("virusshare") == (cycle == 0)
            fs.start("elastic")
            fs.finish("virusshare", True, items=50)
            fs.complete(data, "partial")
        assert fs.pending(data) == ["elastic"]
        assert not fs.due(data, now[0] + delay - 1)
        now[0] += delay
        assert fs.due(data, now[0])
    now[0] = 1000 + 43200
    with fs.run(data, only=True) as data:
        assert fs.wanted("virusshare")
        fs.finish("elastic", True)
        fs.complete(data, True)
        assert not fs.pending(data) and data["cycle"] == 0


def test_rate_limit_persisted_other_channel_stays_available():
    blocked = Mock(side_effect=urllib.error.HTTPError("SECRET", 429, "", {"Retry-After": "600"}, None))
    trace = []
    with fs.run({}, notify=trace.append) as data:
        fs.start("ja3")
        with pytest.raises(urllib.error.HTTPError):
            fs.request("ja3", [("mirror", blocked)])
    with fs.run(data, notify=trace.append):
        fs.start("ja3")
        assert fs.request("ja3", [("mirror", blocked), ("direct", lambda: b"x")]) == (b"x", "direct")
    assert blocked.call_count == 1 and trace[0]["reason"] == "rate_limit" and "SECRET" not in str(trace)


def test_failed_mirror_falls_back_without_accepting_corrupted_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "FEEDS_DIR", tmp_path)
    monkeypatch.setattr(updater, "_mirror_manifest", lambda: {"files": {"virusshare_00517": {}}})
    mirror = Mock(side_effect=updater.MirrorError("SHA-256 не совпал"))
    direct = Mock(return_value=b"a" * 32 + b"\n")
    monkeypatch.setattr(updater, "mirror_file", mirror)
    monkeypatch.setattr(updater, "_download", direct)
    trace = []
    with fs.run({}, notify=trace.append) as data:
        fs.start("virusshare")
        assert updater._virusshare_from_mirror(1, None, None) is True
        assert updater._virusshare_from_mirror(1, None, None) is True
    assert mirror.call_count == direct.call_count == 1
    assert trace[0]["event"] == "DB_HASH_MISMATCH" and trace[0]["list"] == 517
    assert trace[1]["result"] == "ok" and trace[1]["channel"] == "direct"
    assert data["feeds"]["virusshare"]["items"] == 1
    assert (tmp_path / "virusshare_00517.md5.bin").read_bytes() == bytes.fromhex("aa"*16)


def test_probe_is_read_only_without_manifest(monkeypatch):
    monkeypatch.setattr(updater, "_download", Mock(side_effect=TimeoutError()))
    monkeypatch.setattr(updater, "mirror_base", lambda: "https://example.org/")
    monkeypatch.setattr(updater.urllib.request, "urlopen", Mock(side_effect=TimeoutError()))
    write = Mock()
    monkeypatch.setattr(updater, "_write_atomic", write)
    result = list(updater.probe_sources())
    assert "Таймаут" in result[0] and any("Elastic" in s for s in result)
    write.assert_not_called()
