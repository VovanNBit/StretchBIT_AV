"""Локальная сборка C++23 replay-worker; без установки SDK или запуска образцов."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "native" / "analysis"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_hashes() -> dict[str, str]:
    inputs = {p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(SOURCE.rglob("*")) if p.is_file()}
    script = Path(__file__).resolve()
    inputs[script.relative_to(ROOT).as_posix()] = digest(script)
    return inputs


def build(out: Path, *, vcvars: Path | None = None, sanitize: bool = False,
          allocation_profile: bool = False, storage_experiment: bool = False) -> dict:
    if sanitize and allocation_profile:
        raise ValueError("ASan и профилирование аллокаций требуют отдельных сборок")
    if os.name != "nt":
        raise OSError("Первая версия worker требует Windows")
    if vcvars is None:
        candidates = sorted(Path(os.environ.get("ProgramFiles", r"C:\Program Files")).glob(
            "Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvars64.bat"), reverse=True)
        if not candidates:
            raise FileNotFoundError("Не найден установленный MSVC vcvars64.bat")
        vcvars = candidates[0]
    vcvars = vcvars.resolve(strict=True)
    if any(c in str(vcvars) for c in '"&|<>^%\r\n'):
        raise ValueError("Недопустимый путь vcvars")
    configured = subprocess.run(f'cmd /d /c ""{vcvars}" >nul && set"', capture_output=True,
                                encoding="oem", errors="replace", timeout=30, check=True)
    env = {k.upper(): v for k, v in os.environ.items()}
    env.update((k.upper(), v) for line in configured.stdout.splitlines()
               if "=" in line and not line.startswith("=") for k, v in [line.split("=", 1)])
    for key in ("CL", "_CL_", "LINK", "_LINK_"):
        env.pop(key, None)
    if not sanitize:
        # Удалить абсолютный путь разработчика из __FILE__ в сторонних декодерах.
        env["CL"] = f'/experimental:deterministic "/pathmap:{ROOT}=C:\\StretchBIT"'
    compiler = Path(env["VCTOOLSINSTALLDIR"]) / "bin/Hostx64/x64/cl.exe"
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest_path = out / "build.json"
    upstream = json.loads((SOURCE / "third_party/expat/upstream.json").read_text(encoding="utf-8"))
    for name, expected in upstream["files"].items():
        if digest(SOURCE / "third_party/expat" / name) != expected:
            raise ValueError(f"Изменён upstream Expat: {name}")
    decoders = {}
    for dependency in ("zydis", "zycore", "capstone"):
        directory = SOURCE / "third_party" / dependency
        manifest = json.loads((directory / "upstream.json").read_text(encoding="utf-8"))
        for name, expected in manifest["files"].items():
            if digest(directory / name) != expected:
                raise ValueError(f"Изменён upstream {dependency}: {name}")
        decoders[dependency] = manifest
    inputs = source_hashes()
    build_identity = {"sources": inputs, "compiler_sha256": digest(compiler),
                      "sdk_version": env.get("WINDOWSSDKVERSION"), "sanitize": sanitize,
                      "standard_switch": "/std:c++23preview", "crt": "/MT", "optimization": "/O2",
                      "allocation_profile": allocation_profile, "storage_experiment": storage_experiment}
    build_id = hashlib.sha256(json.dumps(build_identity, sort_keys=True).encode()).hexdigest()
    result = {"kind": "native-worker-build", "schema_version": 1, "standard": "C++23",
              "build_id": build_id, "sources": inputs, "expat": upstream, "commands": [],
              "compiler": str(compiler), "compiler_sha256": digest(compiler),
              "sdk_version": env.get("WINDOWSSDKVERSION"), "sanitize": sanitize,
              "allocation_profile": allocation_profile, "storage_experiment": storage_experiment,
              "decoders": decoders, "status": "building"}
    result["compiler_files"] = {p.name: digest(p) for p in sorted(compiler.parent.iterdir())
                                if p.is_file() and p.suffix.lower() in {".exe", ".dll"}}
    result["link_libraries"] = {}
    for name in ("libcmt.lib", "libcpmt.lib", "libvcruntime.lib", "libucrt.lib",
                 "kernel32.lib", "bcrypt.lib", "advapi32.lib", "psapi.lib"):
        library = next((Path(p) / name for p in env["LIB"].split(";") if (Path(p) / name).is_file()), None)
        if library:
            result["link_libraries"][name] = {"path": str(library), "sha256": digest(library)}

    def run(args: list[str], name: str):
        completed = subprocess.run([str(compiler), *args], env=env, cwd=out,
                                   capture_output=True, timeout=180)
        (out / f"{name}.stdout").write_bytes(completed.stdout)
        (out / f"{name}.stderr").write_bytes(completed.stderr)
        result["commands"].append({"argv": [str(compiler), *args], "returncode": completed.returncode})
        if completed.returncode:
            raise RuntimeError(f"Ошибка сборки: {out / (name + '.stdout')}")

    try:
        c_sources = ["xmlparse.c", "xmlrole.c", "xmltok.c", "xcs.c", "random_rand_s.c"]
        run(["/nologo", "/c", "/TC", "/std:c11", "/O2", "/MT", "/W3", "/DXML_STATIC",
             *(["/fsanitize=address", "/Zi"] if sanitize else []),
             "/I" + str(SOURCE / "config"), "/I" + str(SOURCE / "third_party/expat"),
             *[str(SOURCE / "third_party/expat" / p) for p in c_sources]], "expat")
        decoder_defines = ["/DZYDIS_STATIC_BUILD", "/DZYCORE_STATIC_BUILD", "/DZYDIS_DISABLE_ENCODER",
                           "/DZYDIS_DISABLE_FORMATTER", "/DCAPSTONE_STATIC", "/DCAPSTONE_HAS_X86",
                           "/DCAPSTONE_X86_ATT_DISABLE", "/DCAPSTONE_USE_SYS_DYN_MEM"]
        decoder_includes = ["/I" + str(SOURCE / "third_party" / d / "include")
                            for d in ("zydis", "zycore", "capstone")]
        dependency_sources = {
            "zydis": [f"src/{s}.c" for s in ("MetaInfo", "Mnemonic", "Register", "Segment", "SharedData",
                                           "String", "Utils", "Zydis", "Decoder", "DecoderData")],
            "zycore": [f"src/{s}.c" for s in ("Allocator", "ArgParse", "Bitset", "Format", "List", "String",
                                            "Vector", "Zycore")],
            "capstone": [f"{s}.c" for s in ("cs", "Mapping", "MCInst", "MCInstrDesc", "MCRegisterInfo",
                                           "SStream", "utils")] + [
                f"arch/X86/{s}.c" for s in ("X86Disassembler", "X86DisassemblerDecoder",
                                          "X86IntelInstPrinter", "X86InstPrinterCommon", "X86Mapping", "X86Module")],
        }
        decoder_objects = []
        for dependency, sources in dependency_sources.items():
            objects = out / dependency
            objects.mkdir(exist_ok=True)
            run(["/nologo", "/c", "/TC", "/std:c11", "/O2", "/MT", "/W3", "/D_CRT_SECURE_NO_WARNINGS",
                 *(["/fsanitize=address", "/Zi"] if sanitize else []), *decoder_defines, *decoder_includes,
                 "/I" + str(SOURCE / "third_party" / dependency / "src"), "/Fo" + str(objects) + "\\",
                 *[str(SOURCE / "third_party" / dependency / p) for p in sources]], dependency)
            decoder_objects.extend(str(objects / (Path(p).stem + ".obj")) for p in sources)
        cpp_sources = ["value.cpp", "model.cpp", "normalize.cpp", "pcode.cpp", "correlate.cpp",
                        "allocation_profile.cpp", "process_security.cpp", "decoder_observer.cpp",
                        "semantic_analysis.cpp", "engine_refinement.cpp",
                       *(["../experiments/storage.cpp"] if storage_experiment else ["worker.cpp"])]
        binary_name = "analysis-storage-experiment.exe" if storage_experiment else "analysis-worker.exe"
        run(["/nologo", "/c", "/TP", "/std:c++23preview", "/Zc:__cplusplus", "/permissive-",
             "/utf-8", "/EHsc", "/O2", "/MT", "/W4", "/WX", "/sdl", "/guard:cf",
             *(["/fsanitize=address", "/Zi"] if sanitize else []),
             *(["/DSBIT_ALLOCATION_PROFILE"] if allocation_profile else []),
             *(["/DSBIT_STORAGE_EXPERIMENT"] if storage_experiment else []),
             *decoder_defines, *decoder_includes,
             f'/DSBIT_BUILD_ID="{build_id}"', "/I" + str(SOURCE / "include"),
             "/I" + str(SOURCE / "third_party/expat"),
             "/DXML_STATIC", *[str(SOURCE / "src" / p) for p in cpp_sources]], "cpp")
        run(["/nologo", "/MT", *(["/fsanitize=address"] if sanitize else []),
              *[str(out / (Path(p).stem + ".obj")) for p in c_sources + cpp_sources],
              *decoder_objects,
              "/Fe:" + str(out / binary_name), "/link", "/INCREMENTAL:NO",
              "/Brepro", "/DYNAMICBASE", "/NXCOMPAT", "/guard:cf", "bcrypt.lib", "advapi32.lib", "psapi.lib"], "link")
        result["status"] = "complete"
        result["binary_name"] = binary_name
        result["binary_sha256"] = digest(out / binary_name)
        if sanitize:
            runtime = compiler.parent / "clang_rt.asan_dynamic-x86_64.dll"
            target = out / runtime.name
            target.write_bytes(runtime.read_bytes())
            result["sanitizer_runtime"] = {"path": target.name, "sha256": digest(target)}
        (out / "implementation").mkdir(exist_ok=True)
        for relative in inputs:
            target = out / "implementation" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
    except Exception as exc:
        result["status"], result["error"] = "failed", str(exc)
        raise
    finally:
        manifest_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "build/analysis-worker")
    parser.add_argument("--vcvars", type=Path)
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--allocation-profile", action="store_true")
    parser.add_argument("--storage-experiment", action="store_true")
    args = parser.parse_args(argv)
    result = build(args.out, vcvars=args.vcvars, sanitize=args.sanitize, allocation_profile=args.allocation_profile,
                   storage_experiment=args.storage_experiment)
    print(f"C++23 build: {args.out / result['binary_name']} ({result['binary_sha256']})")


if __name__ == "__main__":
    main()
