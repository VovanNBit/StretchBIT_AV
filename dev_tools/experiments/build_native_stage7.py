"""Одна тестовая редакция; без installed merges, установки, AMSI build и запуска GUI."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
ORACLES = {f"analyzer.native_{name}" for name in ("model", "normalize", "pcode", "correlate")}
BUILD = ROOT / "build/stage7-gui"


def main():
    from dev_tools import build_release as release, distribution
    from PyInstaller.archive.readers import CArchiveReader
    report = BUILD
    report.mkdir(parents=True, exist_ok=True)
    target = ROOT / "dist/stage7-gui/StretchBIT"
    inventory_only = sys.argv[1:] == ["--inventory-only"]
    if target.exists() and not inventory_only:
        raise SystemExit("dist/StretchBIT уже существует: не перезаписываем прежнюю сборку")
    from dev_tools.decompiler import package_decompiler
    package_decompiler.prepare()
    worker = package_decompiler.WORKER / "analysis-worker.exe"
    meta = json.loads(worker.with_name("build.json").read_bytes())
    worker_sha = hashlib.sha256(worker.read_bytes()).hexdigest()
    assert meta["status"] == "complete" and not meta["sanitize"] and not meta["storage_experiment"]
    assert meta["binary_sha256"] == worker_sha and not meta["allocation_profile"]
    for name, digest in meta["sources"].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name
    app = target / "app"
    if not inventory_only:
        release.check_windivert()
        scanner = release.Scanner(ROOT)
        profile = distribution.Distribution({}, {})
        archive_key = release.prepare_archive_key(profile.settings, scanner)
        with tempfile.TemporaryDirectory(prefix="sbit-stage7-") as folder:
            hook = Path(folder) / "stretchbit_distribution.py"
            profile.write_hook(hook)
            subprocess.run([sys.executable, "-m", "PyInstaller", "--distpath", str(target.parent),
                            "--workpath", str(BUILD / "pyinstaller"), str(ROOT / "StretchBIT.spec"),
                            "--", "--distribution-hook", str(hook)], check=True, cwd=ROOT)
        release.copy_vpn_cores(app)
        release.copy_decompilers(app)
        release.copy_signatures(app)
        release.copy_windivert(app)
        (app / "edition.txt").write_text("test", encoding="utf-8")
        (target / "Compare-decompilation.cmd").write_text(
            '@echo off\r\ncd /d "%~dp0"\r\nstart "" "StretchBIT.exe" --native-stage7-view\r\n',
            encoding="ascii", newline="")
    analysis = ast.literal_eval((BUILD / "pyinstaller/StretchBIT/Analysis-00.toc").read_text(encoding="utf-8"))
    entries = [item for section in analysis if isinstance(section, list)
               for item in section if isinstance(item, tuple) and len(item) == 3]
    assert not ORACLES.intersection(item[0] for item in entries)
    assert not any(any(name.replace(".", "/") + ".py" in item[1].replace("\\", "/")
                       for name in ORACLES) for item in entries)
    archive = CArchiveReader(str(target / "StretchBIT.exe"))
    pyz_name = next(name for name in archive.toc if name.endswith(".pyz"))
    modules = archive.open_embedded_archive(pyz_name).toc
    pyz = archive.open_embedded_archive(pyz_name)
    assert not ORACLES.intersection(modules)
    assert "analyzer.native_controller" in modules
    assert "bench.resources" in modules
    def normalized(code):
        return code.replace(co_filename="", co_consts=tuple(
            normalized(value) if isinstance(value, types.CodeType) else value for value in code.co_consts))
    runtime_sources = {}
    for module in ("analyzer.native_controller", "analyzer.native_tasks", "analyzer.native_stage7",
                   "analyzer.native_integration", "analyzer.native_worker", "analyzer.rizin",
                   "analyzer.decompview", "analyzer.unpack", "bootstrap"):
        source = ROOT / (module.replace(".", "/") + ".py")
        raw = source.read_bytes()
        assert normalized(pyz.extract(module)) == normalized(compile(raw, str(source), "exec")), module
        runtime_sources[source.relative_to(ROOT).as_posix()] = hashlib.sha256(raw).hexdigest()
    assert list((app / "scanner").glob("_native*.pyd"))
    packaged = app / "tools/bin/native-analysis/analysis-worker.exe"
    assert hashlib.sha256(packaged.read_bytes()).hexdigest() == worker_sha
    assert not any(p.name.startswith("clang_rt.asan") for p in app.rglob("*"))
    if not inventory_only:
        release.prepare_archive(target, archive_key=archive_key, scanner=scanner)
    inventory = {p.relative_to(target).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(target.rglob("*")) if p.is_file()}
    (report / "packaging.json").write_text(json.dumps({
        "schema": "native-stage7-packaging-v1", "edition": "test", "worker_sha256": worker_sha,
        "analysis_oracles_absent": True, "pyz_oracles_absent": True,
        "runtime_source_sha256": runtime_sources, "runtime_pyz_matches_source": True,
        "pyz_modules": sorted(modules), "files": inventory,
        "installed_data_merged": False, "installed_or_services_started": False,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Тестовая сборка:", target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
