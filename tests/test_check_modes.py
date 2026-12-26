"""Команды разработчика проверяются без настоящего UAC, сборки и бенчмарка."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from dev_tools import check, check_admin, check_env, check_report
from tests.worker_support import require_worker


@pytest.mark.parametrize("flag,expr", [
    ("--pytest", None), ("--core", "not (native or experiment or bench or admin or optional)"),
    ("--native", "native"), ("--bench", "bench"), ("--experiments", "experiment"), ("--optional", "optional"),
])
def test_groups_are_isolated(monkeypatch, flag, expr):
    monkeypatch.setenv("STRETCHBIT_NATIVE_BENCH", "inherited")
    monkeypatch.setattr(check, "warn_if_running", lambda: None)

    def run(cmd, *, cwd, env):
        assert cmd[:4] == [sys.executable, "-m", "pytest", "tests"]
        assert cmd[cmd.index("-p") + 1] == "dev_tools.check_report"
        assert (cmd[cmd.index("-m", 2) + 1] if "-m" in cmd[2:] else None) == expr
        assert env.get("STRETCHBIT_NATIVE_BENCH") == ("1" if expr == "bench" else None)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(check.subprocess, "run", run)
    assert check.main([flag]) == 0
    assert os.environ["STRETCHBIT_NATIVE_BENCH"] == "inherited"


@pytest.mark.parametrize("flag", ["--pytest", "--fix", "--core", "--bench", "--doctor"])
def test_no_combined_elevation(flag):
    with pytest.raises(SystemExit, match="2"):
        check.main(["--admin", flag])


def test_doctor_checks_versions_without_running_tests(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(check_env, "ROOT", tmp_path)
    (tmp_path / "requirements.txt").write_text("example~=2.3.0 # note")
    (tmp_path / "requirements-dev.txt").write_text("-r requirements.txt\nmissing")

    def version(name):
        if name == "missing":
            raise check_env.metadata.PackageNotFoundError(name)
        return "2.2.0"

    monkeypatch.setattr(check_env.metadata, "version", version)
    monkeypatch.setattr(check_env, "optional_components", lambda: [("worker", False)])
    monkeypatch.setattr(check.subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    assert check.main(["--doctor"]) == 2
    output = capsys.readouterr().out
    assert "example~=2.3.0" in output and "2.2.0" in output and "missing" in output
    assert sys.executable in output


def test_skips_grouped_and_empty_suite_not_successful():
    lines = []
    report = SimpleNamespace(longrepr=("file", 123, "Skipped: WinError 1314"))
    reporter = SimpleNamespace(stats={"skipped": [report, report]}, write_line=lines.append, write_sep=lambda *_: None)
    session = SimpleNamespace(testscollected=2, config=SimpleNamespace(
        pluginmanager=SimpleNamespace(get_plugin=lambda _: reporter)), exitstatus=0)
    check_report.pytest_terminal_summary(reporter)
    assert len(lines) == 1 and "2 ×" in lines[0] and "--admin" in lines[0]
    check_report.pytest_sessionfinish(session, 0)
    assert session.exitstatus == 5
    reporter.stats["passed"] = [report]
    session.exitstatus = 0
    check_report.pytest_sessionfinish(session, 0)
    assert session.exitstatus == 0


@pytest.mark.parametrize("code,expected", [(1314, check_admin.MissingPrivilege), (5, OSError), (112, OSError)])
def test_only_missing_privilege_skips_link(tmp_path, monkeypatch, code, expected):
    def deny(*args, **kwargs):
        error = OSError()
        error.winerror = code
        raise error

    monkeypatch.setattr(Path, "symlink_to", deny)
    with pytest.raises(expected):
        check_admin.check_link(tmp_path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows")
def test_worker_missing_override_is_failure(tmp_path, monkeypatch):
    missing = tmp_path / "missing.exe"
    monkeypatch.delenv("STRETCHBIT_ANALYSIS_WORKER", raising=False)
    with pytest.raises(pytest.skip.Exception):
        require_worker(missing)
    monkeypatch.setenv("STRETCHBIT_ANALYSIS_WORKER", str(missing))
    with pytest.raises(pytest.fail.Exception):
        require_worker(missing)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows")
def test_admin_only_runs_fixed_helper_and_respects_cancellation(monkeypatch):
    from service import elevate

    calls = []

    def cancel(pointer):
        info = pointer._obj
        calls.append((info.lpVerb, info.lpFile, info.lpParameters))
        return 0

    shell = SimpleNamespace(ShellExecuteExW=cancel)
    monkeypatch.setattr(check.ctypes, "WinDLL", lambda *a, **kw: shell)
    monkeypatch.setattr(check.ctypes, "get_last_error", lambda: elevate.ERROR_CANCELLED)
    assert check.main(["--admin"]) == 1
    args = ["-I", "-S", "-B", str(check.ROOT / "dev_tools/check_admin.py")]
    assert calls == [("runas", sys.executable, check.subprocess.list2cmdline(args))]
