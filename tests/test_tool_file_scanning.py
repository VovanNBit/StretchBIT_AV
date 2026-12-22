"""Привилегированная проверка файла: только mock/собственные временные файлы."""
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from service import toolbroker, toolops, toolscanfiles, toolviews, winapi
from scanner import engine, pool

OWNER = ("S-1-5-21-1-2-3-1001", 2, 100)


def job(action, **request):
    return toolbroker.Job(OWNER, action, request=request)


@pytest.mark.parametrize("args", [
    {"action": "files.inspect", "handle": True},
    {"action": "files.inspect", "handle": -1},
    {"action": "files.inspect", "handle": 0},
    {"action": "files.inspect", "handle": 2 ** 64},
    {"action": "files.inspect", "handle": 123, "path": r"C:\secret.exe"},
    {"action": "files.scan", "ref": "a" * 64, "rules": "user.yar"},
])
def test_file_scan_never_accepts_path_code_or_unvalidated_handle(args):
    with pytest.raises(ValueError):
        toolbroker.validate(args)


def test_inspection_uses_only_original_clients_native_handle(monkeypatch):
    operations = toolops.Operations()
    calls = []
    monkeypatch.setattr(winapi, "take_handle", lambda pid, value: calls.append((pid, value)) or 456)
    monkeypatch.setattr(winapi, "final_path", lambda handle: r"C:\Windows\protected.exe")
    monkeypatch.setattr(winapi, "close", lambda handle: calls.append(("close", handle)))
    monkeypatch.setattr(toolscanfiles, "stamp", lambda handle: [1, 2, 3, 0, 10, 5, 6])
    monkeypatch.setattr(toolscanfiles, "validate_path", lambda path: None)
    ref = operations.run(job("files.inspect", handle=123))["ref"]
    selected = operations.catalog.get(OWNER, "scan-file", ref)
    assert selected.value == {"path": r"C:\Windows\protected.exe"}
    assert calls == [(100, 123), ("close", 456)]
    with pytest.raises(PermissionError):
        operations.catalog.get((OWNER[0], 2, 101), "scan-file", ref)


def test_file_inspection_rejects_oversized_and_non_executable_objects(monkeypatch):
    operations = toolops.Operations()
    closed = []
    monkeypatch.setattr(winapi, "take_handle", lambda *args: 456)
    monkeypatch.setattr(winapi, "final_path", lambda handle: r"C:\Windows\protected.exe")
    monkeypatch.setattr(winapi, "close", closed.append)
    monkeypatch.setattr(toolscanfiles, "stamp", lambda handle: [1, 2, 3, 1, 0, 5, 6])
    monkeypatch.setattr(toolops, "_trusted_path", lambda *args, **kwargs: None)
    with pytest.raises(PermissionError):
        operations.run(job("files.inspect", handle=123))
    assert closed == [456]
    with pytest.raises(PermissionError):
        toolscanfiles.validate_path(Path(r"C:\Windows\secret.txt"))


def test_file_scan_revalidates_identity_before_reading(monkeypatch):
    operations = toolops.Operations()
    ref = operations.catalog.issue(OWNER, "scan-file", {"path": r"C:\Windows\protected.exe"}, [1])
    calls = []
    monkeypatch.setattr(toolscanfiles, "validate_path", lambda path: None)
    monkeypatch.setattr(toolscanfiles, "stamp", lambda handle: [2])
    monkeypatch.setattr(winapi, "open_file", lambda *args: 456)
    monkeypatch.setattr(winapi, "close", calls.append)
    monkeypatch.setattr(winapi, "fd_from_handle", lambda *args: pytest.fail("Read changed file"))
    with pytest.raises(ValueError):
        operations.run(job("files.scan", ref=ref))
    assert calls == [456]


def test_file_scan_reads_locked_handle_but_returns_only_diagnostic_fields(monkeypatch, tmp_path):
    path = tmp_path / "own.exe"
    path.write_bytes(b"sample")
    operations = toolops.Operations()
    ref = operations.catalog.issue(OWNER, "scan-file", {"path": str(path)}, [1])
    monkeypatch.setattr(toolscanfiles, "validate_path", lambda path: None)
    monkeypatch.setattr(toolscanfiles, "stamp", lambda handle: [1])
    monkeypatch.setattr(winapi, "final_path", lambda handle: str(path))
    monkeypatch.setattr(winapi, "open_file", lambda *args: os.open(path, os.O_RDONLY | os.O_BINARY))
    monkeypatch.setattr(winapi, "fd_from_handle", lambda handle, write: handle)

    def close(handle):
        if handle:
            os.close(handle)

    monkeypatch.setattr(winapi, "close", close)
    monkeypatch.setattr(toolscanfiles, "analyze", lambda data, target: {
        "reason": "hash match", "sha256": hashlib.sha256(data).hexdigest()})
    result = operations.run(job("files.scan", ref=ref))
    assert result == {"reason": "hash match", "sha256": hashlib.sha256(b"sample").hexdigest()}


def test_backend_analysis_uses_fixed_bases_and_never_exports_match_strings(monkeypatch):
    from scanner import heuristics, yara_engine
    from processmanager import memscan
    monkeypatch.setattr(toolscanfiles, "_signatures", set())
    monkeypatch.setattr(memscan, "get_rules", lambda kind: "fixed rules" if kind == "all" else None)
    monkeypatch.setattr(yara_engine, "match_details", lambda rules, path, data: [
        SimpleNamespace(rule="FixedRule", strings=["PRIVATE_CONTENT"])])
    monkeypatch.setattr(heuristics, "analyze_pe", lambda *args: pytest.fail("Unneeded heuristic"))
    result = toolscanfiles.analyze(b"PRIVATE_CONTENT", Path(r"C:\Windows\program.exe"))
    assert result["reason"] == engine.CHECK_PREFIX + "FixedRule"
    assert "PRIVATE_CONTENT" not in str(result)


def test_pool_retries_only_access_errors_and_preserves_original_user_whitelist(monkeypatch):
    from service import toolclient
    calls = []
    monkeypatch.setattr(toolclient, "available", lambda action: action == "files.scan")
    monkeypatch.setattr(toolviews, "scan_denied_file", lambda path:
                        calls.append(path) or engine.finding("hash match", "a" * 64))
    original = FileNotFoundError("missing")
    assert pool.privileged_retry("sample.exe", original) == (None, original)
    assert not calls
    assert pool.privileged_retry("sample.exe", PermissionError("denied"))[0] == "hash match"
    assert pool.privileged_retry("sample.exe", PermissionError("denied"), {"a" * 64}) == (None, None)


def test_gui_sends_attribute_handle_not_path_to_backend(monkeypatch):
    calls = []
    monkeypatch.setattr(winapi, "open_file", lambda path, access, *args: calls.append((path, access)) or 123)
    monkeypatch.setattr(winapi, "close", lambda handle: calls.append(("close", handle)))

    def run(action, **kwargs):
        calls.append((action, kwargs))
        return {"ref": "a" * 64} if action == "files.inspect" else {
            "reason": None, "sha256": "b" * 64}
    monkeypatch.setattr(toolviews.toolclient, "run", run)
    assert toolviews.scan_denied_file(r"C:\Windows\private.exe") is None
    assert calls[0] == (r"C:\Windows\private.exe", 0x80)
    assert calls[1] == ("files.inspect", {"handle": 123, "wait_busy": 5})
    assert calls[2] == ("files.scan", {"ref": "a" * 64, "wait_busy": 5})
