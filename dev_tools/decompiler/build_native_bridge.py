"""Pinned isolated Windows SDK/decompiler build; never installs into tools/bin or user paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
RIZIN = "c3a90e9226d977f58f4e9c75f78fa6b07afe13c7"
PLUGIN = "999df7b8e78919b75a330b4710acaf8f956f65cc"
GHIDRA = "3e5d774389b3c4ff1c089ddf822f071c10f548a8"
WRAP_PINS = {
    "capstone-v5.wrap": ("v5", "53cd8b3d01bcdcbab52017a314beea3fcea696a3"),
    "libmspack.wrap": ("v1.11", "305907723a4e7ab2018e58040059ffb5e77db837"),
}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build(out, phase):
    out = out.resolve()
    if not out.is_relative_to(ROOT / "build") or out.is_symlink():
        raise ValueError("Build must be local and below this checkout's build/")
    out.mkdir(parents=True, exist_ok=True)
    logs = out / "logs"
    logs.mkdir(exist_ok=True)
    manifest_path = out / "build.json"
    manifest = json.loads(manifest_path.read_bytes()) if manifest_path.exists() else {
        "schema": "native-source-bridge-build-v1", "rizin": RIZIN, "rz_ghidra": PLUGIN,
        "ghidra": GHIDRA, "commands": [], "status": "in-progress",
        "scope": "Windows x64 SDK and Ghidra C++ decompiler, x86/x64 Sleigh only; no Java GUI"}
    manifest["python"] = sys.version
    env = {k.upper(): v for k, v in os.environ.items()}
    # Localized MSVC emits the native Windows code page even through pipes.
    # UTF-8 mode makes Meson's compiler detection crash before compilation.
    env["PYTHONUTF8"] = "0"

    def save():
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    def run(name, args, cwd=None, timeout=1800):
        started = time.monotonic()
        result = subprocess.run([str(x) for x in args], cwd=cwd or ROOT, env=env,
                                capture_output=True, timeout=timeout)
        serial = len(manifest["commands"])
        (logs / f"{serial:03d}-{name}.stdout").write_bytes(result.stdout)
        (logs / f"{serial:03d}-{name}.stderr").write_bytes(result.stderr)
        manifest["commands"].append({"name": name, "argv": [str(x) for x in args],
                                     "returncode": result.returncode,
                                     "seconds": round(time.monotonic() - started, 3)})
        save()
        if result.returncode:
            raise RuntimeError(f"{name}: exit {result.returncode}; see {logs}")
        return result.stdout.decode("utf-8", "replace").strip()

    def checkout(folder, repository, commit, sparse=None):
        if (folder / ".git").exists():
            assert run("source-head", ["git", "-C", folder, "rev-parse", "HEAD"]) == commit
            return
        if folder.exists() and any(folder.iterdir()):
            raise ValueError(f"Refusing nonempty non-repository source path: {folder}")
        folder.mkdir(parents=True, exist_ok=True)
        run("git-init", ["git", "init", "-q", folder])
        run("git-config", ["git", "-C", folder, "config", "core.autocrlf", "false"])
        run("git-config", ["git", "-C", folder, "config", "core.longpaths", "true"])
        run("git-remote", ["git", "-C", folder, "remote", "add", "origin",
                          f"https://github.com/{repository}.git"])
        run("git-fetch", ["git", "-C", folder, "fetch", "--depth=1", "--filter=blob:none", "origin", commit])
        if sparse:
            run("git-sparse", ["git", "-C", folder, "sparse-checkout", "set", *sparse])
        run("git-checkout", ["git", "-C", folder, "checkout", "--detach", "FETCH_HEAD"])
        assert run("source-head", ["git", "-C", folder, "rev-parse", "HEAD"]) == commit

    venv = out / "venv"
    python = venv / "Scripts/python.exe"
    rizin, plugin = out / "src/rizin", out / "src/rz-ghidra"
    prefix = out / "prefix"
    try:
        if phase in ("all", "prepare"):
            if not python.exists():
                run("venv", [sys.executable, "-m", "venv", venv])
            requirements = Path(__file__).with_name("native_bridge_requirements.txt")
            run("build-tools", [python, "-m", "pip", "install", "--cache-dir", out / "pip-cache", "--require-hashes",
                                "--only-binary=:all:", "-r", requirements])
            manifest["requirements_sha256"] = digest(requirements)
            manifest["build_tools"] = run("pip-freeze", [python, "-m", "pip", "freeze"]).splitlines()
            checkout(rizin, "rizinorg/rizin", RIZIN)
            checkout(plugin, "rizinorg/rz-ghidra", PLUGIN)
            for path, repo in (("ghidra/ghidra", "rizinorg/ghidra"),
                               ("third-party/pugixml", "zeux/pugixml")):
                commit = run("submodule-pin", ["git", "-C", plugin, "ls-tree", "HEAD", path]).split()[2]
                if "ghidra" in path:
                    assert commit == GHIDRA
                checkout(plugin / path, repo, commit, [
                    "Ghidra/Features/Decompiler/src/decompile/cpp",
                    "Ghidra/Processors/x86/data/languages"] if "ghidra" in path else None)
            manifest["status"] = "prepared"
            save()
        if phase in ("all", "configure", "compile", "smoke-sdk", "reproduce"):
            candidates = sorted(Path(os.environ.get("ProgramFiles", "C:/Program Files")).glob(
                "Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvars64.bat"), reverse=True)
            if not candidates:
                raise FileNotFoundError("MSVC vcvars64.bat unavailable")
            configured = subprocess.run(f'cmd /d /c ""{candidates[0]}" >nul && set"',
                                        capture_output=True, encoding="oem", errors="replace", check=True)
            env.update((key.upper(), value) for line in configured.stdout.splitlines()
                       if "=" in line and not line.startswith("=") for key, value in [line.split("=", 1)])
            for key in ("CL", "_CL_", "LINK", "_LINK_"):
                env.pop(key, None)
            env["PATH"] = str(venv / "Scripts") + os.pathsep + env["PATH"]
            env["VSLANG"] = "1033"  # Meson must not decode localized MSVC banners as UTF-8.
            env["CL"] = "/Brepro"
            env["LINK"] = "/Brepro"
            env["PKG_CONFIG_PATH"] = str(prefix / "lib/pkgconfig")
            manifest["toolchain"] = {"vcvars": str(candidates[0]),
                                     "msvc": env.get("VCTOOLSVERSION"),
                                     "windows_sdk": env.get("WINDOWSSDKVERSION"),
                                     "compiler_sha256": digest(Path(env["VCTOOLSINSTALLDIR"]) /
                                                               "bin/Hostx64/x64/cl.exe")}
            if phase in ("all", "configure"):
                # Upstream wraps include a moving branch/tag: freeze only these
                # dependency metadata lines, not Rizin algorithms or safety checks.
                for name, (ref, commit) in WRAP_PINS.items():
                    path = rizin / "subprojects" / name
                    text = path.read_text(encoding="utf-8")
                    old, new = "revision = " + ref, "revision = " + commit
                    if new not in text:
                        if old + "\n" not in text:
                            raise ValueError(f"Unexpected upstream wrap: {name}")
                        path.write_text(text.replace(old + "\n", new + "\n"), encoding="utf-8", newline="\n")
                    directory = next((line.split("=", 1)[1].strip() for line in text.splitlines()
                                      if line.startswith("directory =")), Path(name).stem)
                    subproject = rizin / "subprojects" / directory
                    if (subproject / ".git").exists():
                        run("pin-existing-dependency", ["git", "-C", subproject, "checkout", "--detach", commit])
                manifest["dependency_wrap_pins"] = {name: commit for name, (_, commit) in WRAP_PINS.items()}
                reconfigure = ["--reconfigure"] if (out / "rizin-build/meson-private/coredata.dat").exists() else []
                run("rizin-configure", [venv / "Scripts/meson.exe", "setup", *reconfigure,
                                        out / "rizin-build", rizin,
                                        "--buildtype=release", "--prefix=" + str(prefix),
                                        "--libdir=lib", "-Dportable=true", "-Denable_tests=false",
                                        "-Denable_rz_test=false", "-Ddebugger=false",
                                        "-Duse_capstone_version=v5"])
                manifest["status"] = "configured"
                save()
            if phase in ("all", "compile"):
                run("rizin-build", [venv / "Scripts/ninja.exe", "-C", out / "rizin-build", "-j4"])
                run("rizin-sdk-install", [venv / "Scripts/meson.exe", "install", "-C", out / "rizin-build",
                                          "--no-rebuild"])
                run("ghidra-configure", [venv / "Scripts/cmake.exe", "-S", plugin, "-B", out / "plugin-build",
                                        "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                                        "-DCMAKE_PREFIX_PATH=" + str(prefix),
                                        "-DCMAKE_INSTALL_PREFIX=" + str(prefix),
                                        "-DPKG_CONFIG_EXECUTABLE=" + str(venv / "Scripts/pkgconf.exe"),
                                        "-DBUILD_CUTTER_PLUGIN=OFF", "-DBUILD_SLEIGH_PLUGIN=OFF",
                                        "-DRIZIN_INSTALL_PLUGDIR=lib/rizin/plugins", "-DUSE_SYSTEM_ZLIB=OFF"])
                run("ghidra-build", [venv / "Scripts/cmake.exe", "--build", out / "plugin-build", "--parallel", "4"])
                run("ghidra-install", [venv / "Scripts/cmake.exe", "--install", out / "plugin-build"])
                manifest["installed_files"] = {p.relative_to(prefix).as_posix(): digest(p)
                                                for p in sorted(prefix.rglob("*")) if p.is_file()}
                manifest["status"] = "built-not-yet-smoke-tested"
                save()
            if phase in ("all", "smoke-sdk"):
                probe = out / "sdk-probe"
                probe.mkdir(exist_ok=True)
                smoke = Path(__file__).with_name("native_bridge_sdk_smoke.cpp")
                (probe / "CMakeLists.txt").write_text(
                    "cmake_minimum_required(VERSION 3.20)\nproject(sdk_probe LANGUAGES CXX)\n"
                    "find_package(Rizin REQUIRED Core)\n"
                    f'add_executable(sdk_probe "{smoke.as_posix()}")\n'
                    f'target_include_directories(sdk_probe PRIVATE "{(prefix / "include").as_posix()}")\n'
                    'find_library(GHIDRA_IMPORT NAMES core_ghidra PATHS '
                    f'"{(prefix / "lib/rizin/plugins").as_posix()}" NO_DEFAULT_PATH REQUIRED)\n'
                    "target_link_libraries(sdk_probe PRIVATE Rizin::Core ${GHIDRA_IMPORT})\n",
                    encoding="utf-8")
                run("sdk-configure", [venv / "Scripts/cmake.exe", "-S", probe, "-B", out / "sdk-probe-build",
                                       "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                                       "-DCMAKE_PREFIX_PATH=" + str(prefix),
                                       "-DPKG_CONFIG_EXECUTABLE=" + str(venv / "Scripts/pkgconf.exe")])
                run("sdk-build", [venv / "Scripts/cmake.exe", "--build", out / "sdk-probe-build", "--parallel", "2"])
                env["PATH"] = os.pathsep.join(str(prefix / p) for p in ("bin", "lib", "lib/rizin/plugins")) + \
                    os.pathsep + env["PATH"]
                output = run("sdk-run", [out / "sdk-probe-build/sdk_probe.exe"], timeout=30)
                modules = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
                assert modules.get("sdk_core") == "ok"
                assert all(Path(modules[key]).resolve().is_relative_to(prefix)
                           for key in ("core_module", "ghidra_module"))
                manifest["sdk_smoke"] = modules
                manifest["status"] = "sdk-linked-and-smoke-tested"
            if phase == "reproduce":
                expected = {
                    "core_ghidra.dll": prefix / "lib/rizin/plugins/core_ghidra.dll",
                    "ghidra/sleigh/x86.sla": prefix / "lib/rizin/plugins/rz_ghidra_sleigh/x86.sla",
                    "ghidra/sleigh/x86-64.sla": prefix / "lib/rizin/plugins/rz_ghidra_sleigh/x86-64.sla",
                }
                before = {name: digest(path) for name, path in expected.items()}
                run("plugin-clean-rebuild", [venv / "Scripts/cmake.exe", "--build", out / "plugin-build",
                                              "--clean-first", "--parallel", "4"])
                after = {name: digest(out / "plugin-build" / name) for name in expected}
                manifest["same_path_clean_rebuild"] = {"before": before, "after": after,
                                                       "byte_identical": before == after}
                save()
                if before != after:
                    raise ValueError("Plugin/Sleigh clean rebuild is not byte-identical; retain both identities")
                manifest["status"] = "sdk-smoke-tested-plugin-reproduced"
        manifest.pop("error", None)
        save()
    except Exception as exc:
        manifest["status"] = "blocked"
        manifest["error"] = str(exc)
        save()
        raise
    print(manifest["status"], out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "build/native-bridge-20261214")
    parser.add_argument("--phase", choices=("all", "prepare", "configure", "compile", "smoke-sdk", "reproduce"),
                        default="all")
    args = parser.parse_args()
    build(args.out, args.phase)
