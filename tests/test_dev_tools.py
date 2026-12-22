"""Перенос инструментов. Только временные данные, без сети, компиляции и установки."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

import pytest

from dev_tools import build_release
from dev_tools.decompiler import build_tools, package_decompiler
from dev_tools.diagnostics import import_reports, recover_own_logs
from dev_tools.experiments import nonfp_pilot

ROOT = Path(__file__).resolve().parents[1]


def _copy(project, paths):
    for path in paths:
        target = project / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target)


def _run(cwd, script, *args):
    return subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(script), *args],
                          cwd=cwd, capture_output=True, encoding="utf-8", timeout=30)


def test_release_sums_from_another_directory(tmp_path):
    project = tmp_path / "Копия проекта"
    script = "dev_tools/build_release.py"
    _copy(project, [script, "dev_tools/secret_scan.py", "appinfo.py", "diag/__init__.py", "diag/edition.py"])
    release = project / "release"
    release.mkdir()
    package = release / f"{build_release.NAME}-{build_release.appinfo.VERSION}.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("sample.txt", b"sample")
    result = _run(tmp_path, project / script, "--sha_R")
    assert result.returncode == 0, result.stderr
    expected = f"{hashlib.sha256(package.read_bytes()).hexdigest()}  {package.name}\n"
    assert (release / "SHA256SUMS").read_text(encoding="utf-8") == expected
    assert not (tmp_path / "release").exists()


def test_mirror_imports_from_sparse_checkout(tmp_path):
    workflow = (ROOT / ".github/workflows/feeds-mirror.yml").read_text(encoding="utf-8")
    block = workflow.split("sparse-checkout: |", 1)[1].split("sparse-checkout-cone-mode:", 1)[0]
    script = "dev_tools/feeds/feeds_mirror.py"
    assert f"run: python {script} out prev" in workflow
    assert set(block.split()) == {script, "ed25519.py"}
    _copy(tmp_path, block.split())
    # Без аргументов загружается модуль подписи и выводится справка. Запросов к базам нет.
    result = _run(tmp_path, tmp_path / script)
    assert result.returncode == 2 and script in result.stdout, result.stderr


@pytest.mark.parametrize("script", [
    "benchmarks/decompiler_bench.py", "benchmarks/stand.py", "diagnostics/import_reports.py",
    "diagnostics/recover_own_logs.py", "decompiler/build_analysis_worker.py", "decompiler/build_native_bridge.py",
])
def test_script_help_without_project_in_pythonpath(tmp_path, script):
    result = _run(tmp_path, ROOT / "dev_tools" / script, "--help")
    assert result.returncode == 0 and "--help" in result.stdout, result.stderr


def test_dotnet_sources_and_runtime_are_separate(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(build_tools.subprocess, "run", lambda args, **kw: calls.append(args))
    build_tools.dotnet()
    args, = calls
    project = ROOT / "dev_tools/decompiler/dotnet/SbitDotnet.csproj"
    assert project.is_file() and project.with_name("Program.cs").is_file()
    assert args[:3] == ["dotnet", "publish", str(project)]
    assert Path(args[args.index("-o") + 1]) == ROOT / "tools/bin/dotnet"


def test_diagnostics_use_project_data():
    assert import_reports.DEST == ROOT / "user_reports"
    assert recover_own_logs.ROOT == ROOT


def test_moved_evaluator_preserves_old_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(nonfp_pilot, "BUILD", tmp_path)
    old = tmp_path / "evaluator-v3-freeze.json"
    old.write_bytes(b"old")
    output = nonfp_pilot.evaluation_dir()
    assert old.read_bytes() == b"old" and nonfp_pilot.evaluation_dir() == output
    snapshot = output / "freeze.json"
    assert b"dev_tools/experiments/nonfp_pilot.py" in snapshot.read_bytes()
    snapshot.write_bytes(b"{}")
    with pytest.raises(ValueError, match="non-FP"):
        nonfp_pilot.evaluation_dir()


def test_source_archive_keeps_relative_sdk_paths(tmp_path, monkeypatch):
    source = tmp_path / "src"
    for name in ("rizin", "rz-ghidra"):
        (source / name).mkdir(parents=True)
        (source / name / "COPYING").write_bytes(b"license")
    monkeypatch.setattr(package_decompiler.portable, "SRC", source)
    archive = package_decompiler.source_archive(tmp_path / "source.zip")
    with zipfile.ZipFile(archive) as z:
        instructions = z.read("BUILD.txt").decode()
        for name in ("build_native_bridge.py", "build_release_engine.py", "native_bridge_requirements.txt",
                     "native_bridge_sdk_smoke.cpp", "ghidra_recovery.patch"):
            path = f"dev_tools/decompiler/{name}"
            assert z.read(path) == (ROOT / path).read_bytes()
            if name.endswith(".py"):
                assert path in instructions
        assert not any(name.startswith("tools/") for name in z.namelist())
