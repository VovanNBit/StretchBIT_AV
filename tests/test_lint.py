"""Регламент разработки и точечные проверки правил линтера."""
from importlib.util import find_spec
import subprocess
import sys
from types import SimpleNamespace

import pytest

from dev_tools import check


@pytest.mark.parametrize("flag,expected", [
    ([], ["pytest", "ruff", "git", "git"]),
    (["--failed"], ["pytest"]), (["--pytest"], ["pytest"]),
    (["--ruff"], ["ruff"]), (["--fix"], ["ruff"]), (["--diff"], ["git", "git"]),
])
def test_check_commands(monkeypatch, tmp_path, flag, expected):
    calls = []
    docs = tmp_path / "docs"
    (docs / ".git").mkdir(parents=True)
    monkeypatch.setattr(check, "DOCS", docs)
    monkeypatch.setattr(check, "find_spec", lambda _: True)
    monkeypatch.setattr(check, "warn_if_running", lambda: None)
    monkeypatch.chdir(tmp_path)

    def run(cmd, *, cwd, env=None):
        if cmd[0] == "git":
            assert cmd == ["git", "diff", "--check"]
            assert cwd == (docs if "git" in calls else check.ROOT)
            calls.append("git")
        else:
            assert cmd[:2] == [sys.executable, "-m"] and cwd == check.ROOT
            calls.append(cmd[2])
            if cmd[2] == "pytest":
                assert cmd[3] == "tests" and env["QT_QPA_PLATFORM"] == "offscreen"
                assert any(a.startswith("--basetemp=") for a in cmd)
                assert ("--last-failed-no-failures=none" in cmd) == ("--failed" in flag)
            else:
                assert cmd[3] == "check" and cmd[-1] == "."
                assert ("--fix" in cmd) == ("--fix" in flag)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(check.subprocess, "run", run)
    assert check.main(flag) == 0
    assert calls == expected


def test_failed_pytest_still_runs_other_checks_once(monkeypatch):
    calls = []
    monkeypatch.setattr(check, "pytest_suite", lambda failed: calls.append("pytest") or 1)
    monkeypatch.setattr(check, "lint", lambda fix: calls.append("ruff") or 0)
    monkeypatch.setattr(check, "diff_check", lambda: calls.append("diff") or 0)
    assert check.main([]) == 1
    assert calls == ["pytest", "ruff", "diff"]


def test_script_runs_outside_project(tmp_path):
    result = subprocess.run([sys.executable, str(check.ROOT / "dev_tools/check.py"), "--help"],
                            cwd=tmp_path, capture_output=True)
    assert result.returncode == 0 and b"--failed" in result.stdout


needs_ruff = pytest.mark.skipif(find_spec("ruff") is None, reason="нет ruff")


@needs_ruff
def test_lint_catches_the_reset_bug(tmp_path, capfd):
    """Ошибка сброса настроек («store = store()» — UnboundLocalError) ловится."""
    bad = tmp_path / "bad.py"
    bad.write_text("def store():\n    return 1\n\n\ndef reset():\n    store = store()\n", encoding="utf-8")
    assert check.lint(paths=[bad]) != 0
    assert "F823" in capfd.readouterr().out


@needs_ruff
def test_silent_except_needs_reason(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("try:\n    x = 1\nexcept Exception:\n    pass\n", encoding="utf-8")
    ok = tmp_path / "ok.py"
    ok.write_text("try:\n    x = 1\nexcept Exception:  # noqa: S110 — причина\n    pass\n", encoding="utf-8")
    assert check.lint(paths=[bad]) != 0
    assert check.lint(paths=[ok]) == 0
