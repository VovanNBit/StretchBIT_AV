"""Контракт baseline и ограниченного IPC; fake engine не анализирует и не запускает PE."""
import errno
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from analyzer import rizin
from analyzer.native_profile import BASELINE, content_id, fingerprint_tree, sha256_file

FAKE_ENGINE = r"""
import sys, time
out = sys.stdout.buffer
out.write(b"ready\0"); out.flush()
for raw in sys.stdin.buffer:
    command = raw.decode().strip()
    if command == "q!":
        break
    if command.startswith("e ghidra."):
        response = b""
    elif command == "hang":
        out.write(b"partial"); out.flush(); time.sleep(60); continue
    elif command == "overflow":
        response = b"x" * 8192
    elif command == "exit":
        out.write(b"incomplete"); out.flush(); sys.exit(9)
    elif command == "diagnostic":
        sys.stderr.buffer.write(b"WARNING: diagnostic\n" * 100); sys.stderr.buffer.flush()
        response = b"ok"
    elif command == "pdgj @ 0x1000":
        sys.stderr.buffer.write(b"WARNING: bin_file_strings: skipped\n" * 2)
        sys.stderr.buffer.flush()
        response = b'{"errors":["Ghidra Decompiler Error: Flow exceeded maximum allowable instructions"]}'
    elif command == "pdgj @ 0x2000":
        response = (b'{"code":"// WARNING: Control flow encountered bad instruction data\\n'
                    b'void f(){ halt_baddata(); }\\n"}')
    elif command.startswith("pdg @"):
        response = b"// WARNING: [rz-ghidra] Detected overlap\nint probe(void) { return 7; }\r\n"
    elif command == "aflj":
        response = b'[{"name":"main","offset":4096,"size":4}]'
    elif command == "iej":
        response = b'[{"vaddr":4096}]'
    else:
        response = command.encode()
    out.write(response + b"\0"); out.flush()
"""


@pytest.fixture
def fake_engine(tmp_path, monkeypatch):
    binary = tmp_path / "input.bin"
    binary.write_bytes(b"input")
    original = subprocess.Popen

    def launch(*args, **kwargs):
        return original([sys.executable, "-u", "-c", FAKE_ENGINE], **kwargs)

    # Popen проверяет cwd даже при замене движка на тестовый интерпретатор.
    monkeypatch.setattr(rizin, "RIZIN_DIR", tmp_path)
    monkeypatch.setattr(rizin.subprocess, "Popen", launch)
    return binary


def test_baseline_profile_is_explicit_and_retains_analysis_threshold():
    assert BASELINE.id == "rizin-standard-v1"
    assert BASELINE.analysis_command(16 * 1024 * 1024) == "aaa"
    assert BASELINE.analysis_command(16 * 1024 * 1024 + 1) == "aa"
    assert BASELINE.max_functions == 20000
    assert "pdb.autoload=0" in BASELINE.settings
    assert "ghidra.verbose=true" in BASELINE.plugin_settings


def test_raw_stdout_warnings_and_standard_pipeline(fake_engine):
    with rizin.RizinSession(fake_engine) as session:
        assert session.startup_stdout == b"ready"
        functions = session.functions()
        assert session.analyzed and session.analysis_command == "aaa"
        assert functions[0] == {"name": "main", "addr": 4096, "size": 4, "rank": 0}
        result = session.decompile_result(4096)
        assert result.profile == BASELINE.id
        assert b"\r\n" in result.raw_stdout
        assert "\r" not in result.code
        assert "Detected overlap" in result.code and len(result.warnings) == 1
        text, count = session.decompile(4096)
        assert "Detected overlap" in text and count == 1
    assert session.proc.poll() is not None
    session.close()  # idempotent


@pytest.mark.parametrize("command,message,partial", [
    ("hang", "Таймаут", b"partial"), ("overflow", "превысил", b"x" * 1024),
    ("exit", "до конца ответа", b"incomplete"),
])
def test_transport_failure_is_bounded_and_preserves_partial(fake_engine, command, message, partial):
    session = rizin.RizinSession(fake_engine, limits=rizin.SessionLimits(command_timeout=0.3, max_response=1024))
    with pytest.raises(rizin.RizinError, match=message) as error:
        session.cmd(command)
    assert error.value.partial == partial
    assert error.value.command == command
    assert session.proc.poll() is not None
    assert all(not thread.is_alive() for thread in session._readers)


def test_stderr_is_drained_and_truncation_is_explicit(fake_engine):
    session = rizin.RizinSession(fake_engine, limits=rizin.SessionLimits(max_stderr=100))
    assert session.cmd("diagnostic") == "ok"
    session.close()
    assert session.stderr_bytes == (b"WARNING: diagnostic\n" * 100)[:100]
    assert session.stderr_truncated
    assert "неполная" in session.diagnostics
    assert "WARNING: diagnostic" in rizin.with_diagnostics("", session.diagnostics)


def test_commands_are_serialized(fake_engine):
    with rizin.RizinSession(fake_engine) as session, ThreadPoolExecutor(max_workers=4) as pool:
        commands = [f"probe{i}" for i in range(20)]
        assert list(pool.map(session.cmd, commands)) == commands


def test_gui_diagnostics_are_scoped_to_address(fake_engine):
    with rizin.RizinSession(fake_engine) as session:
        code, errors = session.gui_code(4096)
        assert not code and errors == ("Ghidra Decompiler Error: Flow exceeded maximum allowable instructions",)
        code, errors = session.gui_code(8192)
        assert not errors and "halt_baddata();" in code and "WARNING:" in code
        assert "Flow exceeded" not in code and "bin_file_strings" not in code
        legacy, errors = session.gui_code(12288)
        assert "Detected overlap" in legacy and not errors and "bin_file_strings" not in legacy
    assert session.diagnostics.count("bin_file_strings") == 2


def test_broken_stdin_keeps_stderr_in_exception(fake_engine):
    session = rizin.RizinSession(fake_engine)
    session.cmd("diagnostic")
    original = session.proc.stdin

    class BrokenInput:
        def write(self, _data):
            raise BrokenPipeError("broken stdin")

        def flush(self):
            original.flush()

        def close(self):
            original.close()

    session.proc.stdin = BrokenInput()
    with pytest.raises(rizin.RizinError, match="Ошибка IPC") as error:
        session.cmd("next")
    assert error.value.stderr.startswith(b"WARNING: diagnostic")
    assert "WARNING: diagnostic" in str(error.value)
    assert session.proc.poll() is not None


def test_close_after_abort_with_buffered_input(fake_engine):
    from analyzer.native_tasks import Cancellation

    token = Cancellation()
    session = rizin.RizinSession(fake_engine, cancel=token)
    session.proc.stdin.write(b"pending\n")  # close() попробует сбросить буфер в уже закрытый канал
    token.cancel()
    session.proc.wait(timeout=2)
    session.close()
    session.close()
    assert not token._callbacks
    assert all(pipe.closed for pipe in (session.proc.stdin, session.proc.stdout, session.proc.stderr))
    assert all(not reader.is_alive() for reader in session._readers)


def test_abort_skips_quit_command_while_poll_is_stale(fake_engine, monkeypatch):
    session = rizin.RizinSession(fake_engine)
    session.abort()
    session.proc.wait(timeout=2)
    monkeypatch.setattr(session.proc, "poll", lambda: None)
    session.proc.stdin = Mock(wraps=session.proc.stdin)
    session.close()
    session.proc.stdin.write.assert_not_called()


def test_unexpected_stdin_close_error_still_releases_other_pipes(fake_engine):
    session = rizin.RizinSession(fake_engine)
    original = session.proc.stdin

    def fail_close():
        original.close()
        raise OSError(errno.EIO, "unexpected")

    session.proc.stdin = Mock(wraps=original)
    session.proc.stdin.close.side_effect = fail_close
    with pytest.raises(OSError, match="unexpected"):
        session.close()
    assert session.proc.stdout.closed and session.proc.stderr.closed


@pytest.mark.parametrize("value", ["x\nq!", "x\rq!", "x\x00", """a'b"c"""])
def test_quote_rejects_ambiguous_or_multiline_arguments(value):
    with pytest.raises(ValueError):
        rizin.quote(value)


@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan")])
def test_limits_reject_unbounded_values(value):
    with pytest.raises(ValueError):
        rizin.SessionLimits(command_timeout=value)


@pytest.mark.parametrize("value", [True, 1.5])
def test_buffer_limits_require_integer_sizes(value):
    with pytest.raises(ValueError):
        rizin.SessionLimits(max_response=value)

@pytest.mark.parametrize("response", ["not json", "{}", "null"])
def test_invalid_json_does_not_become_empty_function_list(fake_engine, monkeypatch, response):
    with rizin.RizinSession(fake_engine) as session:
        session.analyzed = True
        monkeypatch.setattr(session, "cmd", lambda *_args, **_kwargs: response)
        with pytest.raises(rizin.RizinError, match="aflj"):
            session.functions()


def test_startup_timeout_preserves_partial_and_stderr(fake_engine, monkeypatch):
    engine = r"""
import sys, time
sys.stderr.buffer.write(b"ERROR: startup failure\n"); sys.stderr.buffer.flush()
sys.stdout.buffer.write(b"startup partial"); sys.stdout.buffer.flush()
time.sleep(60)
"""
    monkeypatch.setattr(sys.modules[__name__], "FAKE_ENGINE", engine)
    with pytest.raises(rizin.RizinError, match="Таймаут") as error:
        rizin.RizinSession(fake_engine, limits=rizin.SessionLimits(startup_timeout=0.5))
    assert error.value.partial == b"startup partial"
    assert error.value.command == "<startup>"
    assert error.value.stderr == b"ERROR: startup failure\n"
    assert str(error.value).count("startup failure") == 1


def test_bad_command_does_not_desynchronize_session(fake_engine):
    with rizin.RizinSession(fake_engine) as session:
        with pytest.raises(ValueError):
            session.cmd("probe\nq!")
        assert session.cmd("next") == "next"


@pytest.mark.parametrize("code", ["", "// WARNING: overlap\nint probe(void) { return 7; }\n"])
def test_native_view_preserves_diagnostics_and_baseline_label(tmp_path, monkeypatch, code):
    from types import SimpleNamespace
    from analyzer.decompile import native_function
    from analyzer.unpack import Node
    result = rizin.Decompilation(BASELINE.id, 4096, code.encode(), code,
                                 ("// WARNING: overlap",) if code else (), "ERROR: engine detail\n", 0.1)
    fake = SimpleNamespace(decompile_result=lambda _addr: result, disassemble=lambda _addr: "ret\n")
    monkeypatch.setattr(rizin, "session", lambda _path: fake)
    text, language, note = native_function(Node("probe", "function", owner="input", ref="0x1000"))
    assert "ERROR: engine detail" in text
    assert "Убрано" not in note
    if code:
        assert code in text and "rizin-standard-v1" in note and language == "c"
    else:
        assert "ret" in text and language == "asm"


def test_session_cache_uses_content_not_only_path_or_stat(tmp_path, monkeypatch):
    path = tmp_path / "input.bin"
    path.write_bytes(b"first")
    instances = []

    class Session:
        def __init__(self, path):
            self.input_sha256 = sha256_file(path)
            self.proc = self
            self.closed = False
            instances.append(self)

        def poll(self):
            return 0 if self.closed else None

        def close(self):
            self.closed = True

    monkeypatch.setattr(rizin, "RizinSession", Session)
    monkeypatch.setattr(rizin, "_sessions", {})
    first = rizin.session(path)
    assert rizin.session(path) is first
    stat = path.stat()
    path.write_bytes(b"other")
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    second = rizin.session(path)
    assert second is not first and first.closed and len(instances) == 2


def test_tool_fingerprint_includes_types_sleigh_and_dlls(tmp_path):
    (tmp_path / "share").mkdir()
    (tmp_path / "rizin.exe").write_bytes(b"exe")
    (tmp_path / "core_ghidra.dll").write_bytes(b"plugin")
    types = tmp_path / "share" / "types.sdb"
    types.write_bytes(b"types")
    first = fingerprint_tree(tmp_path)
    assert set(first["files"]) == {"rizin.exe", "core_ghidra.dll", "share/types.sdb"}
    types.write_bytes(b"changed")
    assert fingerprint_tree(tmp_path)["sha256"] != first["sha256"]
    assert content_id({"a": 1, "b": 2}) == content_id(json.loads('{"b":2,"a":1}'))
