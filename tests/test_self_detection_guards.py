"""Самосканирование и экспорт журналов: только собственные временные объекты."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import ownproc
import quarantine
from dev_tools.diagnostics import recover_own_logs


def test_backend_monitor_excludes_program_reports_and_logs(monkeypatch, tmp_path):
    from service import core
    import datadirs
    monkeypatch.setattr(datadirs, "ROOT", tmp_path / "own")
    monkeypatch.setattr(core, "service_system_folders", lambda: [])
    mon = core.ServiceCore._default_monitor(NS(folder=tmp_path / "state"), [tmp_path], lambda *a: None)
    assert (tmp_path / "own").resolve() in mon.exclude
    monkeypatch.setattr("monitor.check_file", lambda *a: pytest.fail("Не читать собственный журнал"))
    log = tmp_path / "own" / "reports" / "activity" / "events.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text("YARA: SharpAdidnsdump", encoding="utf-8")
    mon._handle(log, 0)


def test_automatic_quarantine_has_independent_internal_data_barrier(tmp_path, monkeypatch):
    import datadirs
    monkeypatch.setattr(datadirs, "REPORTS", tmp_path / "reports")
    path = tmp_path / "reports" / "activity" / "events.jsonl"
    with pytest.raises(OSError, match="собственных"):
        quarantine._check_automatic_target(path)
    quarantine._check_automatic_target(tmp_path / "unrelated" / "events.jsonl")


def test_owned_file_sid_is_saved_for_future_restoration(tmp_path, monkeypatch):
    import os
    if os.name != "nt":
        pytest.skip("Windows file handles")
    from service import winapi
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", tmp_path / "q")
    path = tmp_path / "fixture.txt"
    path.write_bytes(b"own fixture")
    with path.open("rb") as stream:
        import msvcrt
        expected = winapi.handle_owner_sid(msvcrt.get_osfhandle(stream.fileno()))
    key = quarantine.quarantine_file(path, "own fixture")
    assert quarantine._read_meta(key)["sid"] == expected and expected


def test_authenticated_peer_is_own_but_pid_reuse_is_not(monkeypatch):
    monkeypatch.setattr(ownproc, "_known", {})
    import psutil
    created = [100]
    monkeypatch.setattr(psutil, "Process", lambda pid: NS(create_time=lambda: created[0]))
    ownproc.remember(999999)
    assert ownproc.is_program(999999)
    created[0] = 200
    monkeypatch.setattr(ownproc, "program_exe", lambda: "")
    assert not ownproc.is_program(999999)


def test_memory_scan_never_matches_rules_against_known_engine(monkeypatch):
    from processmanager import memscan
    monkeypatch.setattr(ownproc, "is_own_process", lambda pid: True)
    rules = NS(match=lambda **kw: pytest.fail("Не сканировать собственную YARA-базу"))
    result = memscan.scan_process(rules, 999999, full=True)
    assert not result.matches and "движка" in result.message


def test_worker_registers_real_pid_not_venv_redirector(monkeypatch):
    from scanner import pool
    process = NS(pid=111, stdout=object())
    monkeypatch.setattr(pool.subprocess, "Popen", lambda *a, **kw: process)
    monkeypatch.setattr(pool, "read_frame", lambda stream: ("ready", 222))
    registered = []
    monkeypatch.setattr(ownproc, "remember", registered.append)
    worker = pool._Worker(1)
    assert worker.pid == 222 and registered == [222]


def test_recover_log_copies_preserves_all_originals_and_quarantine(tmp_path):
    q = tmp_path / "quarantine_data"
    q.mkdir()
    key = "a" * 32
    data = b"YARA names in own log"
    stored = bytes(value ^ quarantine.XOR_KEY[i % len(quarantine.XOR_KEY)] for i, value in enumerate(data))
    (q / (key + ".quar")).write_bytes(stored)
    meta = {"id": key, "original_path": str(tmp_path / "logs" / "app.log.1"),
            "encoding": quarantine.ENCODING, "sha256": hashlib.sha256(data).hexdigest(),
            "sid": "", "status": "quarantined"}
    raw = json.dumps(meta).encode()
    (q / (key + ".json")).write_bytes(raw)
    original = tmp_path / "logs" / "app.log.1"
    original.parent.mkdir()
    original.write_bytes(b"newer user data")
    exported = recover_own_logs.export(tmp_path)
    assert Path(exported[0]).read_bytes() == data
    assert original.read_bytes() == b"newer user data"
    assert (q / (key + ".quar")).read_bytes() == stored and (q / (key + ".json")).read_bytes() == raw
    with pytest.raises(FileExistsError):
        recover_own_logs.export(tmp_path)
    assert not list((tmp_path / "reports" / "recovered-logs").glob(".log-copy-*"))


def test_recovery_never_exports_other_quarantined_files(tmp_path):
    for name in ("eicar.exe", "somebody.log", "app.log.exe", "..\\other\\secret.txt"):
        assert not recover_own_logs.own_log(tmp_path, str(tmp_path / name))


def test_recovery_respects_requested_time_window(tmp_path):
    from datetime import datetime
    folder = tmp_path / "quarantine_data"
    folder.mkdir()
    for key, when in (("a" * 32, "2026-11-28T03:00:00"), ("b" * 32, "2026-11-28T03:49:00"),
                      ("c" * 32, "2026-11-28T04:10:00")):
        (folder / (key + ".json")).write_text(json.dumps({
            "id": key, "quarantined_at": when, "original_path": str(tmp_path / "logs" / "app.log")}))
    rows = recover_own_logs.candidates(
        tmp_path, since=datetime.fromisoformat("2026-11-28T03:32:59"),
        until=datetime.fromisoformat("2026-11-28T04:02:59"))
    assert [row["id"] for row in rows] == ["b" * 32]
