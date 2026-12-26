import json
from pathlib import Path

import pytest

from dev_tools import build_release
from dev_tools.decompiler import package_decompiler as pack


def test_isolated_paths_and_no_stock_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(build_release, "ROOT", tmp_path)
    monkeypatch.setattr(build_release, "ISOLATED", True)
    assert build_release.output_dir() == tmp_path / "release" / build_release.appinfo.VERSION
    tools = tmp_path / "tools/bin"
    for folder in ("rizin", "native-analysis", "dotnet"):
        (tools / folder).mkdir(parents=True)
        (tools / folder / "old.exe").touch()
    monkeypatch.setattr(pack, "package", lambda dest: None)
    app = tmp_path / "output"
    build_release.copy_decompilers(app)
    assert [p.relative_to(app).as_posix() for p in app.rglob("old.exe")] == ["tools/bin/dotnet/old.exe"]


def test_verified_runtime_rejects_duplicate_wrong_plugin_or_worker(tmp_path, monkeypatch):
    root = tmp_path / "tools/bin/rizin"
    worker = root.parent / "native-analysis"
    plugin = root / pack.PLUGINS / "core_ghidra.dll"
    for file in [root / "bin/rizin.exe", plugin, worker / "analysis-worker.exe",
                 *(root / pack.LANGUAGES / name for name in ("ARM.ldefs", "AARCH64.ldefs", "x86.sla", "x86-64.sla"))]:
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"fixture")
    expected = tmp_path / "expected"
    expected.write_bytes(plugin.read_bytes())
    monkeypatch.setattr(pack.portable, "PLUGIN", expected)
    (worker / "build.json").write_text(json.dumps({"binary_sha256": pack.digest(plugin)}), encoding="utf-8")
    pack.verify(tmp_path)
    for path in (root / "rizin.exe", plugin, worker / "analysis-worker.exe"):
        old = path.read_bytes() if path.exists() else None
        path.write_bytes(b"wrong")
        with pytest.raises(ValueError):
            pack.verify(tmp_path)
        if old is None:
            path.unlink()
        else:
            path.write_bytes(old)


@pytest.mark.native
def test_rc_integrity_if_built():
    if not (pack.WORKER / "build.json").is_file():
        pytest.skip("нужен C++23-worker RC")
    manifest = pack.worker_manifest(pack.WORKER)
    assert manifest["standard"] == "C++23"
    assert not any(Path(p).is_absolute() for p in manifest["sources"])
    assert "commands" not in manifest


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16le"])
def test_local_source_paths_are_not_packaged(tmp_path, encoding):
    module = tmp_path / "example.dll"
    module.write_bytes("C:/Users/Example/project/src/lib.cpp".encode(encoding))
    with pytest.raises(ValueError):
        pack.check_portable([module])
    module.write_bytes("C:/StretchBIT/src/lib.cpp".encode(encoding))
    pack.check_portable([module])


def test_frozen_engine_resolves_resources_from_its_own_bin(tmp_path, monkeypatch):
    """Проверить реальные команды запуска без необходимости иметь установленный SDK."""
    import subprocess
    import sys
    from analyzer import rizin

    root = tmp_path / "Тест RC" / "rizin"
    (root / "bin").mkdir(parents=True)
    sample = tmp_path / "input.bin"
    sample.write_bytes(b"test")
    monkeypatch.setattr(rizin, "_PACKAGED", True)
    monkeypatch.setattr(rizin, "RECOVERY_SDK", root)
    monkeypatch.setattr(rizin, "recovery_available", lambda: True)
    commands = []
    real_popen = subprocess.Popen
    real_command = rizin.RizinSession.cmd

    def launch(args, **kw):
        assert Path(args[0]) == root / "bin/rizin.exe" and kw["cwd"] == str(root / "bin")
        assert kw["env"]["STRETCHBIT_RZ_BUNDLED"] == "1"
        assert kw["env"]["RZ_NOPLUGINS"] == "1"
        program = r"""
import sys
value = b'false'
sys.stdout.buffer.write(b'\0')
for raw in sys.stdin.buffer:
    cmd = raw.strip()
    if cmd == b'q!':
        break
    if cmd == b'e ghidra.recover=true':
        value = b'true'
    sys.stdout.buffer.write((value if cmd == b'e ghidra.recover' else b'') + b'\0')
"""
        return real_popen([sys.executable, "-u", "-c", program], **kw)

    def cmd(self, text, **kw):
        commands.append(text)
        return real_command(self, text, **kw)

    monkeypatch.setattr(rizin.subprocess, "Popen", launch)
    monkeypatch.setattr(rizin.RizinSession, "cmd", cmd)
    with rizin.RizinSession(sample, gui=True) as engine:
        assert engine.recovery
    assert "L '../lib/rizin/plugins/core_ghidra.dll'" in commands
    assert "e ghidra.sleighhome='../lib/rizin/plugins/rz_ghidra_sleigh'" in commands


@pytest.mark.native
@pytest.mark.skipif(not pack.portable.current(), reason="нужна переносимая сборка RC")
def test_packaged_ghidra_finds_windows_abi_in_unicode_path(tmp_path, monkeypatch):
    from analyzer import rizin

    sample = pack.ROOT / "reports/native/engine-integration/iteration2/build-r1/x64/cases.dll"
    if not sample.is_file() or not (pack.WORKER / "build.json").is_file():
        pytest.skip("нужны локальные cases.dll и worker")
    app = tmp_path / "Пример RC" / "app"
    pack.package(app)
    root = app / "tools/bin/rizin"
    monkeypatch.setattr(rizin, "_PACKAGED", True)
    monkeypatch.setattr(rizin, "RECOVERY_SDK", root)
    monkeypatch.setattr(rizin, "RECOVERY_PLUGIN", root / pack.PLUGINS / "core_ghidra.dll")
    monkeypatch.setattr(rizin, "RECOVERY_SLEIGH", root / pack.LANGUAGES)
    with rizin.RizinSession(sample, gui=True) as engine:
        engine.functions()
        assert engine.cmd("afc @ 0x180001084").strip() == "ms"
        code, errors = engine.gui_code(0x180001084)
        assert not errors and "deposit" in code and "no calling convention" not in code
