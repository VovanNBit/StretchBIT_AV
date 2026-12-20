"""Изолированное ядро из IDE. Проверки Windows не запрашивают повышение прав."""
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import psutil
import pytest

from dev_tools import dev_gui
from service import passwordclient, winapi
import trustseal


def test_frozen_cannot_start_any_dev_role(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    for args in ([], ["--check"], ["--core"], ["--approve"]):
        with pytest.raises(SystemExit, match="исходников"):
            dev_gui.main(args)


def test_gui_requires_ordinary_ide_and_defaults_to_elevated_core(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(dev_gui, "_run", lambda folder, mode: calls.append((folder, mode)))
    monkeypatch.setattr(dev_gui, "_profile", lambda: tmp_path)
    monkeypatch.setattr(trustseal, "is_admin", lambda: True)
    with pytest.raises(PermissionError, match="без прав"):
        dev_gui.main([])
    assert not calls
    monkeypatch.setattr(trustseal, "is_admin", lambda: False)
    assert dev_gui.main([]) == 0
    assert calls == [(tmp_path, "gui")]


def test_declined_uac_does_not_start_gui_or_fallback(monkeypatch):
    requests = []
    monkeypatch.setattr(dev_gui, "_launch",
                        lambda *argv, elevated: requests.append((argv, elevated)))
    with pytest.raises(PermissionError, match="UAC"), dev_gui._running_core("gui"):
        pytest.fail("Отмена не разрешает запуск GUI")
    (args, elevated), = requests
    assert elevated and args[0] == "--core" and args[-1] == "gui"
    assert args[2] == str(os.getpid())


def test_private_pipe_rejects_replaced_gui_and_other_processes():
    owner = 42, 23, "S-1-5-21-99", 1
    peer = SimpleNamespace(pid=42, extra={"birth": 23}, sid=owner[2], session=1, elevated=False)
    dev_gui._check_client(peer, owner, "status")
    for changed in ({"pid": 99}, {"extra": {"birth": 24}}, {"sid": "S-1-5-18"}, {"session": 2}):
        other = SimpleNamespace(**(vars(peer) | changed))
        with pytest.raises(PermissionError):
            dev_gui._check_client(other, owner, "dev.stop")
    peer.pid = 44
    with pytest.raises(PermissionError):
        dev_gui._check_client(peer, owner, "access.approve")
    peer.elevated = True
    dev_gui._check_client(peer, owner, "access.approve")
    with pytest.raises(PermissionError):
        dev_gui._check_client(peer, owner, "status")
    peer.session = 3
    with pytest.raises(PermissionError):
        dev_gui._check_client(peer, owner, "access.approve")


def test_approval_is_restricted_to_valid_dev_channel_and_elevated_helper(monkeypatch):
    nonce, ticket = "a" * 32, "b" * 64
    monkeypatch.setattr(trustseal, "is_admin", lambda: False)
    assert dev_gui._approve(nonce, "1", ticket) == 5
    with pytest.raises(ValueError):
        dev_gui._approve(r"\\.\pipe\sbit-service", "1", ticket)
    monkeypatch.setattr(trustseal, "is_admin", lambda: True)
    assert dev_gui._approve(nonce, "1", "invalid") == 5
    seen = []
    monkeypatch.setattr(passwordclient, "_approve_ticket",
                        lambda channel, token: seen.append((channel.name, token)) or 0)
    assert dev_gui._approve(nonce, "1", ticket) == 0
    assert seen == [(dev_gui._pipe(nonce), ticket)]
    with pytest.raises(PermissionError, match="защищённой сборки"):
        passwordclient._request_uac(ticket)


def test_both_editions_exclude_dev_script_even_as_data(monkeypatch):
    spec = (dev_gui.ROOT / "StretchBIT.spec").read_text(encoding="utf-8")
    setup = compile(spec.split("from diag.sourceindex")[0], "StretchBIT.spec", "exec")
    monkeypatch.setattr(sys, "path", sys.path.copy())

    def analysis(scripts, **kwargs):
        assert scripts == [str(dev_gui.ROOT / "gui.py")]
        assert {"dev_tools", "dev_gui"} <= set(kwargs["excludes"])
        assert all(Path(src).name != "dev_gui.py" for src, _ in kwargs["datas"])
        return SimpleNamespace(pure=[], scripts=[], datas=files, binaries=[])

    for edition in ([], ["--test"]):
        monkeypatch.setattr(sys, "argv", ["StretchBIT.spec", *edition])
        files = []
        exec(setup, {"SPECPATH": dev_gui.ROOT, "Analysis": analysis})
        for script in ("dev_gui.py", "check.py", "build_release.py", "feeds/feeds_mirror.py",
                       "decompiler/dotnet/Program.cs", "experiments/nonfp_pilot.py"):
            files[:] = [("renamed.py", str(dev_gui.ROOT / "dev_tools" / script), "DATA")]
            with pytest.raises(SystemExit, match="dev_tools"):
                exec(setup, {"SPECPATH": dev_gui.ROOT, "Analysis": analysis})


def _interactive():
    if not winapi.available() or trustseal.is_admin() or winapi.session_of(os.getpid()) <= 0:
        pytest.skip("Нужен обычный интерактивный сеанс Windows")


def test_command_checks_temporary_profile_without_touching_other_data(tmp_path):
    _interactive()
    script = dev_gui.ROOT / "dev_tools" / "dev_gui.py"
    assert dev_gui.SCRIPT == script
    env = dict(os.environ, STRETCHBIT_CONFIG_DIR=str(tmp_path / "existing"),
               STRETCHBIT_SERVICE_DIR=str(tmp_path / "service"),
               STRETCHBIT_SEAL_DIR=str(tmp_path / "seal"), PYTHONUTF8="1")
    result = subprocess.run([sys.executable, str(script), "--check"], cwd=tmp_path, env=env,
                            capture_output=True, encoding="utf-8", timeout=60)
    assert result.returncode == 0, result.stderr
    assert "OK (check)" in result.stdout
    assert not list(tmp_path.iterdir())


def test_live_core_denies_foreign_python_and_stops_after_gui_error():
    _interactive()
    with pytest.raises(RuntimeError, match="выход окна"), dev_gui._running_core("check") as (nonce, pid):
        process = psutil.Process(pid)
        code = """
import sys
from dev_tools.dev_gui import _connection
c = _connection(sys.argv[1], int(sys.argv[2]))
try:
    c.call("dev.stop")
except PermissionError:
    sys.exit(0)
finally:
    c.close()
sys.exit(1)
"""
        subprocess.run([sys.executable, "-c", code, nonce, str(pid)], cwd=dev_gui.ROOT,
                       check=True, timeout=15)
        assert process.is_running()
        raise RuntimeError("выход окна")
    assert not process.is_running()


def test_core_exits_when_ide_ends_the_gui_process_abruptly():
    _interactive()
    # Завершаем только созданный тестом клиент, минуя finally менеджера контекста.
    code = """
import os
from dev_tools.dev_gui import _running_core
with _running_core("check") as (_, pid):
    print(pid, flush=True)
    os._exit(0)
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=dev_gui.ROOT, check=True,
                            capture_output=True, text=True, timeout=60)
    try:
        process = psutil.Process(int(result.stdout.strip()))
        process.wait(timeout=15)
        assert not process.is_running()
    except psutil.NoSuchProcess:
        pass  # Ядро успело завершиться до открытия дескриптора.
