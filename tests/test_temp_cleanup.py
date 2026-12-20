"""Временные данные принадлежат только запустившей проверку сессии."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

from analyzer import native_stage7
from dev_tools import check


@pytest.mark.parametrize("exit_code", [0, 1, None])
def test_check_cleans_own_tree_even_on_failure(tmp_path, monkeypatch, exit_code):
    other = tmp_path / "stretchbit-tests-other"
    other.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(check, "warn_if_running", lambda: None)

    def run(cmd, *, cwd, env):
        base = Path(next(arg.split("=", 1)[1] for arg in cmd if arg.startswith("--basetemp=")))
        root = Path(env["TEMP"])
        assert root.parent == tmp_path and root != other and root.is_dir()
        assert env["TEMP"] == env["TMPDIR"] == env["TMP"]
        assert base.parent == root and not base.exists()
        base.mkdir()
        (base / "test.bin").write_bytes(b"test")
        (root / "worker.log").touch()
        if exit_code is None:
            raise OSError("test runner")
        return subprocess.CompletedProcess(cmd, exit_code)

    monkeypatch.setattr(check.subprocess, "run", run)
    if exit_code is None:
        with pytest.raises(OSError, match="test runner"):
            check.pytest_suite()
    else:
        assert check.pytest_suite() == exit_code
    assert list(tmp_path.iterdir()) == [other]


def test_direct_pytest_closes_logs_and_removes_profile_on_failed_test(tmp_path):
    # Отдельный pytest без обёртки check.py, с настоящими обработчиками журналов.
    scratch = tmp_path / "temp"
    scratch.mkdir()
    probe = tmp_path / "test_probe.py"
    probe.write_text("""
import os
from pathlib import Path
from diag import log

def test_probe():
    log.setup(worker=True)
    log.log.error('probe')
    paths = [Path(os.environ[k]) for k in ('STRETCHBIT_CONFIG_DIR', 'STRETCHBIT_SEAL_DIR')]
    paths.append(log.LOG_DIR)
    assert log.LOG_FILE.is_file()
    assert all(p.parent == Path(os.environ['TEMP']) and p.is_dir() for p in paths)
    Path('created').write_text('ok')
    assert False
""", encoding="utf-8")
    env = dict(os.environ, TMPDIR=str(scratch), TMP=str(scratch), TEMP=str(scratch),
               PYTHONPATH=os.pathsep.join(map(str, (check.ROOT / "tests", check.ROOT))),
               PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTEST_ADDOPTS="")
    result = subprocess.run([sys.executable, "-m", "pytest", "-p", "conftest", "-q",
                             "--basetemp=work", probe.name], cwd=tmp_path, env=env,
                            capture_output=True, timeout=60)
    assert result.returncode == 1 and (tmp_path / "created").is_file(), (result.stdout, result.stderr)
    assert not list(scratch.glob("sbit-*"))


@pytest.mark.parametrize("provided", [0, 1, 2])
def test_native_check_owns_only_missing_directories(tmp_path, monkeypatch, provided):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    keys = ("STRETCHBIT_CONFIG_DIR", "STRETCHBIT_SEAL_DIR")
    for key in keys:
        monkeypatch.delenv(key, raising=False)
    for key in keys[:provided]:
        (tmp_path / key).mkdir()
        monkeypatch.setenv(key, str(tmp_path / key))
    original = {k: os.environ.get(k) for k in keys}

    def run(argv):
        paths = {Path(os.environ[k]) for k in keys}
        assert len(paths) == 2 and paths == set(tmp_path.iterdir())
        for path in paths:
            (path / "marker").touch()
        if provided == 1:
            raise RuntimeError("interrupted")
        return 2

    monkeypatch.setattr(native_stage7, "_run", run)
    args = ["gui.py", "--decompiler-check", "input", "0", "output.json"]
    if provided == 1:
        with pytest.raises(RuntimeError, match="interrupted"):
            native_stage7.main(args)
    else:
        assert native_stage7.main(args) == 2
    assert {k: os.environ.get(k) for k in keys} == original
    assert set(tmp_path.iterdir()) == {tmp_path / k for k in keys[:provided]}
    assert all((tmp_path / k / "marker").exists() for k in keys[:provided])
