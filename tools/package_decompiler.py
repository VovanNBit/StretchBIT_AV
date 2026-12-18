"""Комплект RC для PyInstaller. SDK и эталонная DLL остаются в рабочей копии."""
import json
from pathlib import Path
import shutil
import zipfile

from tools import build_release_engine as portable
from tools.build_native_bridge import GHIDRA, PLUGIN, RIZIN, ROOT, digest

SDK = ROOT / "build/native-bridge-20261214"
WORKER = ROOT / "build/rc1-native/worker"
PATCH = ROOT / "tools/ghidra_recovery.patch"
PATCH_HASH = "8d46122cbd9d519a33f79761bdfeb421ac739b251ac3619efc3f5be0be04c089"
STOCK = ROOT / "tools/bin/rizin"
PLUGINS = Path("lib/rizin/plugins")
LANGUAGES = PLUGINS / "rz_ghidra_sleigh"
WORKER_LICENSES = ("THIRD_PARTY.md", "third_party/expat/COPYING", "third_party/expat/siphash.h",
                   "third_party/zydis/LICENSE", "third_party/zycore/LICENSE",
                   "third_party/capstone/LICENSE.TXT", "third_party/capstone/LICENSE_LLVM.TXT")


def copy(src, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)


def worker_manifest(worker):
    from tools.build_analysis_worker import SOURCE
    meta = json.loads((worker / "build.json").read_bytes())
    inputs = {p.relative_to(ROOT).as_posix(): digest(p) for p in SOURCE.rglob("*") if p.is_file()}
    inputs["tools/build_analysis_worker.py"] = digest(ROOT / "tools/build_analysis_worker.py")
    if (meta["status"] != "complete" or meta["sources"] != inputs or meta["sanitize"]
            or meta["storage_experiment"] or meta["allocation_profile"]
            or digest(worker / "analysis-worker.exe") != meta["binary_sha256"]):
        raise ValueError("Устаревший или неподходящий C++23-worker")
    return {key: meta[key] for key in ("kind", "schema_version", "standard", "build_id",
                                       "sources", "binary_sha256", "status")}


def copy_worker(worker, dest):
    meta = worker_manifest(worker)
    copy(worker / "analysis-worker.exe", dest / "analysis-worker.exe")
    (dest / "build.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    for name in WORKER_LICENSES:
        copy(ROOT / "native/analysis" / name, dest / "notices" / name)


def check_portable(paths):
    # Не распространять локальные пути в __FILE__ и настройках поиска библиотек.
    patterns = [s.encode(enc) for s in ("c:\\users\\", "c:/users/", str(ROOT).lower(), ROOT.as_posix().lower())
                for enc in ("utf-8", "utf-16le")]
    for path in paths:
        data = path.read_bytes().lower()
        if any(s in data for s in patterns):
            raise ValueError(f"В модуле {path.name} остался путь сборки")


def _check_sdk():
    if digest(PATCH) != PATCH_HASH:
        raise ValueError("Хэш патча не совпал с проверенной сборкой RC")
    sdk = json.loads((SDK / "build.json").read_bytes())
    if (sdk["rizin"], sdk["rz_ghidra"], sdk["ghidra"]) != (RIZIN, PLUGIN, GHIDRA):
        raise ValueError("Нужен проверенный SDK Rizin/Ghidra")


def prepare_sources():
    """Подготовить исходники с патчами без компиляции программы и движка."""
    _check_sdk()
    portable.sources()


def prepare():
    _check_sdk()
    if not portable.current():
        portable.build()
    if not portable.current():
        raise ValueError("Повреждён комплект переносимого движка")
    try:
        worker_manifest(WORKER)
    except (OSError, KeyError, ValueError):
        from tools.build_analysis_worker import build
        build(WORKER)
        worker_manifest(WORKER)


def package(app):
    base = app / "tools/bin"
    dest = base / "rizin"
    if dest.exists() or (base / "native-analysis").exists():
        raise ValueError("Нужен чистый каталог для нативных компонентов")
    copy_worker(WORKER, base / "native-analysis")
    prefix = SDK / "prefix"
    files = json.loads((SDK / "build.json").read_bytes())["installed_files"]
    for name, expected in files.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise ValueError(name)
        if not (name == "bin/rizin.exe" or (name.startswith("bin/") and name.endswith(".dll"))
                or name.startswith(LANGUAGES.as_posix() + "/")
                or (name.startswith("share/") and path.parts[1] not in {"man", "pkgconfig", "gittip", "fortunes"})):
            continue
        if digest(prefix / name) != expected:
            raise ValueError(f"Изменён файл SDK {name}")
        # zlib.dll устанавливается плагином SDK отдельно от библиотек Meson.
        source = portable.PREFIX if path.parts[0] == "bin" and name != "bin/zlib.dll" else prefix
        copy(source / name, dest / name)
    copy(portable.PLUGIN, dest / PLUGINS / "core_ghidra.dll")
    for dll in ("msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
        copy(STOCK / dll, dest / "bin" / dll)
    for path in (STOCK / LANGUAGES).iterdir():
        if path.name.startswith(("ARM", "AARCH64")) and path.suffix in {".ldefs", ".sla", ".pspec", ".cspec"}:
            copy(path, dest / LANGUAGES / path.name)
    shutil.copytree(STOCK / "share/sigdb", dest / "share/sigdb")
    for rel in ("rizin/COPYING", "rizin/COPYING.LESSER", "rz-ghidra/COPYING",
                "rz-ghidra/ghidra/ghidra/LICENSE", "rz-ghidra/ghidra/ghidra/NOTICE",
                "rz-ghidra/third-party/pugixml/LICENSE.md"):
        copy(SDK / "src" / rel, dest / "notices" / rel)
    for name in ("rizin", "rz-ghidra"):
        shutil.copytree(SDK / "src" / name / "LICENSES", dest / "notices" / name / "LICENSES")
    copy(PATCH, dest / "notices" / PATCH.name)
    (dest / "notices/versions.txt").write_text(
        f"Rizin {RIZIN}\nrz-ghidra {PLUGIN}\nGhidra {GHIDRA}\n"
        "StretchBIT 2026-12-18: partial flow, bounded linear probe, instruction overlaps and stack recovery.\n"
        "ARM languages and sigdb: Cutter 2.5.0. See THIRD_PARTY.md.\n", encoding="utf-8")
    check_portable([*dest.rglob("*.dll"), dest / "bin/rizin.exe", base / "native-analysis/analysis-worker.exe"])
    verify(app)


def verify(app):
    base = app / "tools/bin"
    root = base / "rizin"
    for name, path in (("rizin.exe", root / "bin/rizin.exe"),
                       ("core_ghidra.dll", root / PLUGINS / "core_ghidra.dll"),
                       ("analysis-worker.exe", base / "native-analysis/analysis-worker.exe")):
        if list(app.rglob(name)) != [path]:
            raise ValueError(f"Ожидался один экземпляр {name}")
    if digest(root / PLUGINS / "core_ghidra.dll") != digest(portable.PLUGIN):
        raise ValueError("Другая версия Ghidra")
    for name in ("x86.sla", "x86-64.sla", "ARM.ldefs", "AARCH64.ldefs"):
        if not (root / LANGUAGES / name).is_file():
            raise ValueError(name)
    worker = base / "native-analysis"
    if digest(worker / "analysis-worker.exe") != json.loads((worker / "build.json").read_bytes())["binary_sha256"]:
        raise ValueError("Повреждён C++23-worker")


def source_archive(target):
    """Отдельный архив исходников компонентов Rizin, без бинарной сборки и локальных журналов."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as out:
        for folder, name in ((portable.SRC / "rizin", "rizin"), (portable.SRC / "rz-ghidra", "rz-ghidra")):
            for path in sorted(folder.rglob("*")):
                rel = path.relative_to(folder)
                if (set(rel.parts) & {".git", "__pycache__", "packagecache", ".cache"}
                        or path.is_symlink() or not path.is_file()):
                    continue
                out.write(path, f"{name}/{rel.as_posix()}")
        for path in (PATCH, ROOT / "tools/build_release_engine.py", ROOT / "tools/build_native_bridge.py",
                     ROOT / "tools/native_bridge_requirements.txt", ROOT / "tools/native_bridge_sdk_smoke.cpp"):
            out.write(path, "tools/" + path.name)
        out.writestr("BUILD.txt", f"Rizin {RIZIN}\nrz-ghidra {PLUGIN}\nGhidra {GHIDRA}\n"
                     "Windows x64, MSVC. See tools/build_native_bridge.py for Meson/CMake options and pins.\n"
                     "The bundled rz-ghidra tree already includes ghidra_recovery.patch (StretchBIT, 2026-12-18).\n"
                     "Rizin uses a relative data directory when STRETCHBIT_RZ_BUNDLED=1 and cwd is bin.\n"
                     "The exact portable build options are in tools/build_release_engine.py.\n"
                     "Run tools/build_native_bridge.py first in a fresh checkout with Git and MSVC.\n"
                     "Use tools/build_release_engine.py for the application-specific build.\n")
    return target
