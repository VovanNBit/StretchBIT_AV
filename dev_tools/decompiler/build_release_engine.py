"""Переносимая сборка только из подготовленных исходников SDK, без сетевых загрузок."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/rc2-native"
SDK = ROOT / "build/native-bridge-20261214"
SCRIPTS = SDK / "venv/Scripts"
PLUGIN = OUT / "plugin/core_ghidra.dll"
PATCH = Path(__file__).resolve().with_name("ghidra_recovery.patch")
SRC = OUT / "src"
PREFIX = OUT / "stage/StretchBIT"
MANIFEST = OUT / "runtime.json"


def _digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def inventory():
    files = [Path(__file__).resolve(), PATCH, SDK / "build.json", PLUGIN, PREFIX / "bin/rizin.exe",
             SRC / "rizin/librz/util/path.c", SRC / "rizin/librz/util/sys.c",
             *sorted((PREFIX / "bin").glob("*.dll"))]
    return {p.relative_to(ROOT).as_posix(): _digest(p) for p in files}


def current():
    try:
        return json.loads(MANIFEST.read_bytes()) == inventory()
    except (OSError, ValueError):
        return False


def environment():
    vs = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Microsoft Visual Studio"
    vcvars = sorted(vs.glob("*/*/VC/Auxiliary/Build/vcvars64.bat"))[-1]
    result = subprocess.run(f'cmd /d /c ""{vcvars}" >nul && set"', check=True,
                            capture_output=True, encoding="oem", errors="replace")
    env = dict(os.environ)
    env.update((k.upper(), v) for line in result.stdout.splitlines()
               if "=" in line and not line.startswith("=") for k, v in [line.split("=", 1)])
    for key in ("_CL_", "_LINK_"):
        env.pop(key, None)
    env.update(PATH=str(SCRIPTS) + os.pathsep + env["PATH"], VSLANG="1033", LINK="/Brepro",
               CL=f'/Brepro /experimental:deterministic "/pathmap:{ROOT}=C:\\StretchBIT"')
    return env


def sources():
    for name in ("rizin", "rz-ghidra"):
        dest = SRC / name
        if dest.exists():
            continue
        shutil.copytree(SDK / "src" / name, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", "packagecache"))
        if name == "rizin":
            # Переносимый Rizin работает из bin. Старый код теряет не-ASCII при
            # восстановлении абсолютного пути к share/types через имя процесса.
            p = dest / "librz/util/path.c"
            text = p.read_text("utf-8")
            anchor = "static char *set_portable_prefix(void) {\n"
            if text.count(anchor) != 1:
                raise ValueError("Неизвестная версия Rizin")
            p.write_text(text.replace(anchor, anchor +
                         '\t// StretchBIT 2026-12-17: process cwd is the private bin directory.\n'
                         '\tif (rz_sys_getenv_asbool("STRETCHBIT_RZ_BUNDLED")) {\n'
                         '\t\treturn rz_str_dup("..");\n\t}\n'), encoding="utf-8", newline="\n")
        else:
            subprocess.run(["git", "apply", "--directory=" + dest.relative_to(ROOT).as_posix(), PATCH],
                           cwd=ROOT, check=True)
    # rz_file_exists ожидает UTF-8. _getcwd выдаёт системную кодировку Windows.
    p = SRC / "rizin/librz/util/sys.c"
    original = (SDK / "src/rizin/librz/util/sys.c").read_text("utf-8")
    anchor = "\treturn _getcwd(NULL, 0);"
    if original.count(anchor) != 1:
        raise ValueError("Неизвестная реализация rz_sys_getdir")
    patched = original.replace(anchor, """\t// StretchBIT 2026-12-18: keep Windows paths in UTF-8.
	wchar_t *cwd = _wgetcwd(NULL, 0);
	if (!cwd) {
		return NULL;
	}
	char *utf8 = rz_utf16_to_utf8(cwd);
	free(cwd);
	return utf8;""")
    if p.read_text("utf-8") != patched:
        p.write_text(patched, encoding="utf-8", newline="\n")


def build():
    env = environment()
    if MANIFEST.exists() and not current():
        raise ValueError("Изменились компоненты или параметры сборки. Нужна чистая сборка RC.")
    sources()
    obj = OUT / "rz-obj"
    if not (obj / "build.ninja").exists():
        subprocess.run([SCRIPTS / "meson.exe", "setup", obj, SRC / "rizin", "--wrap-mode=nodownload",
                        "--buildtype=release", "--prefix=C:/StretchBIT", "--libdir=lib", "-Dportable=true",
                        "-Denable_tests=false", "-Denable_rz_test=false", "-Ddebugger=false",
                        "-Duse_capstone_version=v5"], env=env, check=True)
    subprocess.run([SCRIPTS / "ninja.exe", "-C", obj, "-j6"], env=env, check=True)
    subprocess.run([SCRIPTS / "meson.exe", "install", "-C", obj, "--destdir", OUT / "stage",
                    "--no-rebuild"], env=env, check=True)
    if not (PREFIX / "bin/rizin.exe").is_file():
        raise FileNotFoundError(PREFIX)
    build_plugin(env)
    MANIFEST.write_text(json.dumps(inventory(), indent=2), encoding="utf-8")


def build_plugin(env):
    cmake = SCRIPTS / "cmake.exe"
    zlib = ROOT / "build/ghidra-recovery/obj/_deps/zlib-src"
    if not (zlib / "CMakeLists.txt").is_file():
        zlib = SDK / "plugin-build/_deps/zlib-src"
    if not (zlib / "CMakeLists.txt").is_file():
        raise FileNotFoundError(zlib)
    env["PKG_CONFIG_PATH"] = str(SDK / "prefix/lib/pkgconfig")
    subprocess.run([cmake, "-S", SRC / "rz-ghidra", "-B", PLUGIN.parent, "-G", "Ninja",
                    "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_PREFIX_PATH={SDK / 'prefix'}",
                    "-DCMAKE_INSTALL_PREFIX=C:/StretchBIT", f"-DFETCHCONTENT_SOURCE_DIR_ZLIB={zlib}",
                    "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", "-DBUILD_CUTTER_PLUGIN=OFF", "-DBUILD_SLEIGH_PLUGIN=OFF",
                    "-DRIZIN_INSTALL_PLUGDIR=lib/rizin/plugins", "-DUSE_SYSTEM_ZLIB=OFF"], env=env, check=True)
    subprocess.run([cmake, "--build", PLUGIN.parent, "--target", "core_ghidra", "--parallel", "5"],
                   env=env, check=True)


if __name__ == "__main__":
    build()
