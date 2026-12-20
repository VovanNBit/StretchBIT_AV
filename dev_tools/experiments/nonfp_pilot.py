"""Изолированный preregistered non-FP пилот; Python — только сборка/транспорт/оценщик."""
import argparse
import base64
from collections import Counter
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from analyzer.native_worker import NativeWorker  # noqa: E402

BUILD = ROOT / "build/nonfp-61-63"
REPORT = ROOT / "reports/native/nonfp-pilot-20261214"
SDK = ROOT / "build/native-bridge-20261214"
WORKER = BUILD / "worker/analysis-worker.exe"
PROJECTS = {
    "cjson": ("DaveGamble/cJSON", "c859b25da02955fef659d658b8f324b5cde87be3",
              ["cJSON.c", "cJSON.h", "LICENSE"],
              ["cJSON_GetArraySize", "cJSON_GetStringValue", "cJSON_InsertItemInArray",
               "cJSON_ReplaceItemViaPointer"]),
    "lz4": ("lz4/lz4", "ebb370ca83af193212df4dcbadcc5d87bc0de2f0",
            ["lib/lz4.c", "lib/lz4.h", "lib/LICENSE"],
            ["LZ4_compressBound", "LZ4_sizeofState", "LZ4_freeStream", "LZ4_attach_dictionary"]),
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def msvc(arch):
    vcvars = sorted(Path(os.environ["ProgramFiles"]).glob(
        "Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvarsall.bat"), reverse=True)[0]
    result = subprocess.run(f'cmd /d /c ""{vcvars}" {arch} >nul && set"', capture_output=True,
                            encoding="oem", errors="replace", timeout=30, check=True)
    env = {k.upper(): v for k, v in os.environ.items()}
    env.update((k.upper(), v) for line in result.stdout.splitlines()
               if "=" in line and not line.startswith("=") for k, v in [line.split("=", 1)])
    for key in ("CL", "_CL_", "LINK", "_LINK_"):
        env.pop(key, None)
    env["PYTHONUTF8"] = "0"
    return env


def prepare():
    frozen = json.loads((REPORT / "freeze.json").read_bytes())
    protocol = ROOT.parent / "myav-ai-docs/ai/native/current/NATIVE_NONFP_PILOT_PROTOCOL.md"
    assert frozen["protocol_sha256"] == sha(protocol if protocol.is_file() else REPORT / "protocol-frozen.md")
    manifest = {"projects": {}, "builds": [], "protocol_sha256": frozen["protocol_sha256"]}
    for project, (repo, commit, files, functions) in PROJECTS.items():
        src = BUILD / "src" / project
        src.mkdir(parents=True, exist_ok=True)
        sources = {}
        for name in files:
            path = src / Path(name).name
            url = f"https://raw.githubusercontent.com/{repo}/{commit}/{name}"
            if not path.exists():
                with urllib.request.urlopen(url, timeout=60) as response:
                    path.write_bytes(response.read())
            sources[name] = {"url": url, "sha256": sha(path)}
        manifest["projects"][project] = {"commit": commit, "sources": sources, "functions": functions}
    for arch in ("x64", "x86"):
        env = msvc(arch)
        for project, (_, _, _, functions) in PROJECTS.items():
            out = BUILD / "corpus" / arch / project
            out.mkdir(parents=True, exist_ok=True)
            source = BUILD / "src" / project / ("cJSON.c" if project == "cjson" else "lz4.c")
            definition = out / "exports.def"
            definition.write_text("LIBRARY pilot\nEXPORTS\n" + "\n".join(functions) + "\n")
            compiler = Path(env["VCTOOLSINSTALLDIR"]) / "bin/Hostx64" / arch / "cl.exe"
            args = [str(compiler), "/nologo", "/LD", "/O1", "/MD", "/Brepro", "/DCJSON_HIDE_SYMBOLS",
                    "/DLZ4_STATIC_LINKING_ONLY", str(source), "/Fopilot.obj", "/Fepilot.dll",
                    "/link", "/DEF:" + str(definition), "/DEBUG:NONE", "/INCREMENTAL:NO",
                    "/OPT:NOICF", "/Brepro"]
            result = subprocess.run(args, cwd=out, env=env, capture_output=True, timeout=120)
            (out / "compile.stdout").write_bytes(result.stdout)
            (out / "compile.stderr").write_bytes(result.stderr)
            assert result.returncode == 0, (out, result.stdout[-2000:], result.stderr[-2000:])
            manifest["builds"].append({"arch": arch, "project": project, "argv": args,
                                       "binary_sha256": sha(out / "pilot.dll"),
                                       "msvc": env["VCTOOLSVERSION"], "sdk": env["WINDOWSSDKVERSION"]})
    write(BUILD / "corpus.json", manifest)
    print("Pinned real upstream units built: 4 DLLs / 16 preregistered cases", flush=True)


def engine(arm):
    if arm == "A":
        prefix = ROOT / "tools/bin/rizin"
        return prefix / "rizin.exe", prefix, prefix / "lib/rizin/plugins/core_ghidra.dll"
    prefix = SDK / "prefix"
    plugin = prefix / "lib/rizin/plugins/core_ghidra.dll"
    if arm in ("C", "C-off"):
        plugin = BUILD / "candidate-build/core_ghidra.dll"
    return prefix / "bin/rizin.exe", prefix / "bin", plugin


def run_engine(arm, binary, commands, log):
    exe, cwd, plugin = engine(arm)
    env = dict(os.environ)
    env["RZ_NOPLUGINS"] = "1"
    env["PATH"] = str(cwd) + os.pathsep + str(SDK / "prefix/lib") + os.pathsep + env["PATH"]
    sleigh = SDK / "prefix/lib/rizin/plugins/rz_ghidra_sleigh"
    base = [f'L "{plugin.as_posix()}"', f'e ghidra.sleighhome="{sleigh.as_posix()}"', "aaa"]
    command = "; ".join(base + commands)
    result = subprocess.run([str(exe), "-NN", "-q", "-e", "scr.color=0", "-e", "pdb.autoload=0",
                             "-c", command, str(binary)],
                            cwd=cwd, env=env, capture_output=True, timeout=120)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.with_suffix(".stdout").write_bytes(result.stdout)
    log.with_suffix(".stderr").write_bytes(result.stderr)
    assert result.returncode == 0, (arm, result.returncode, result.stderr[-1000:])
    assert len(result.stdout) + len(result.stderr) < 8 * 1024**2


def redirect(command, path):
    return f'{command} > "{path.as_posix()}"'


def build_candidate():
    source = BUILD / "candidate-source"
    patch = HERE / "native_nonfp_address.patch"
    if not source.exists():
        shutil.copytree(SDK / "src/rz-ghidra", source, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        subprocess.run(["git", "apply", "--directory=" + source.relative_to(ROOT).as_posix(), str(patch)],
                       cwd=ROOT, check=True, timeout=30)
    subprocess.run(["git", "apply", "--reverse", "--check",
                    "--directory=" + source.relative_to(ROOT).as_posix(), str(patch)],
                   cwd=ROOT, check=True, timeout=30)
    env = msvc("x64")
    scripts = SDK / "venv/Scripts"
    env["PATH"] = str(scripts) + os.pathsep + env["PATH"]
    env["PKG_CONFIG_PATH"] = str(SDK / "prefix/lib/pkgconfig")
    env["CL"] = "/Brepro"
    env["LINK"] = "/Brepro"
    commands = [
        [str(scripts / "cmake.exe"), "-S", str(source), "-B", str(BUILD / "candidate-build"),
         "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_PREFIX_PATH=" + str(SDK / "prefix"),
         "-DCMAKE_INSTALL_PREFIX=" + str(BUILD / "unused-prefix"),
         "-DPKG_CONFIG_EXECUTABLE=" + str(scripts / "pkgconf.exe"),
         "-DBUILD_CUTTER_PLUGIN=OFF", "-DBUILD_SLEIGH_PLUGIN=OFF", "-DBUILD_SLASPECS=OFF",
         "-DRIZIN_INSTALL_PLUGDIR=lib/rizin/plugins", "-DUSE_SYSTEM_ZLIB=OFF"],
        [str(scripts / "cmake.exe"), "--build", str(BUILD / "candidate-build"), "--parallel", "4"],
    ]
    for index, command in enumerate(commands):
        result = subprocess.run(command, env=env, cwd=ROOT, capture_output=True, timeout=600)
        (BUILD / f"candidate-{index}.stdout").write_bytes(result.stdout)
        (BUILD / f"candidate-{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, (index, result.stdout[-2000:], result.stderr[-1000:])
    write(BUILD / "candidate-build.json", {"commands": commands, "patch_sha256": sha(patch),
                                          "plugin_sha256": sha(BUILD / "candidate-build/core_ghidra.dll")})
    print("Candidate plugin built separately; no install performed", flush=True)


def pilot_worker():
    worker = NativeWorker(WORKER)
    if worker.hello.get("nonfp_refinement") != "ordered-ssa-v2":
        worker.close()
        raise RuntimeError("Нужна отдельная сборка non-FP с ordered-ssa-v2")
    return worker


def plan_all():
    rows = json.loads((BUILD / "B-summary.json").read_bytes())
    for row in rows:
        folder = BUILD / "observations/B" / row["arch"] / row["project"]
        name = row["name"]
        artifacts = json.loads((folder / f"{name}.artifacts.json").read_bytes())
        binary = BUILD / "corpus" / row["arch"] / row["project"] / "pilot.dll"
        context = {"binary_sha256": sha(binary), "fresh_baseline": True, "pdb_loaded": False,
                   "format": "pe", "calling_convention": "ms",
                   "language": "x86:LE:64:default:windows" if row["arch"] == "x64" else "x86:LE:32:default:windows",
                   "afvlj_sha256": sha(folder / f"{name}.afvlj")}
        with pilot_worker() as worker:
            worker.begin({"binary_sha256": sha(binary), "architecture": "x86",
                          "bits": 64 if row["arch"] == "x64" else 32, "byte_order": "little"})
            worker.request("normalize", address=row["address"], revision="r0", nonfp=True, artifacts=artifacts)
            worker.analyze_semantics()
            plan = worker.request("plan_refinement", address=row["address"], revision="r0",
                                  policy="native-nonfp-address-v2", engine_context=context)
        write(BUILD / "plans" / row["arch"] / f"{name}.json", plan)
        print(row["arch"], name, plan["status"], plan.get("reasons"), flush=True)


def warnings(code):
    return Counter(re.findall(rb"WARNING:[^\r\n]*", code))


def select_result(before, candidate, decision):
    if warnings(candidate) - warnings(before):
        decision = {"accepted": False, "reason": "new-or-replaced-warning"}
    return decision, candidate if decision.get("accepted") is True else before


def verify_all():
    rows = json.loads((BUILD / "B-summary.json").read_bytes())
    for row in rows:
        arch, project, name = row["arch"], row["project"], row["name"]
        plan = json.loads((BUILD / "plans" / arch / f"{name}.json").read_bytes())
        before = BUILD / "observations/B" / arch / project
        after = BUILD / "observations/C" / arch / project
        off = BUILD / "observations/C-off" / arch / project
        row["C_off_equals_B"] = (before / f"{name}.pdg").read_bytes() == (off / f"{name}.pdg").read_bytes()
        assert row["C_off_equals_B"], (arch, name)
        row["plan_status"] = plan["status"]
        row["reasons"] = plan["reasons"]
        row["verification"] = {"accepted": False, "reason": "planner-abstained"}
        if plan["status"] == "candidate":
            with pilot_worker() as worker:
                worker.begin({"binary_sha256": plan["binary_sha256"], "architecture": "x86",
                              "bits": 64 if arch == "x64" else 32, "byte_order": "little"})
                for revision, folder in (("r0", before), ("r1", after)):
                    artifacts = json.loads((folder / f"{name}.artifacts.json").read_bytes())
                    worker.request("normalize", address=row["address"], revision=revision,
                                   nonfp=True, artifacts=artifacts)
                    worker.analyze_semantics(revision=revision)
                row["verification"] = worker.verify_refinement(plan)
        raw_b = (before / f"{name}.pdg").read_bytes()
        raw_c = (after / f"{name}.pdg").read_bytes()
        assert hashlib.sha256(raw_b).hexdigest() == row["c_sha256"]
        row["raw_changed"] = raw_b != raw_c
        row["C_sha256"] = hashlib.sha256(raw_c).hexdigest()
        row["C_warnings"] = raw_c.count(b"WARNING:")
        row["verification"], effective = select_result(raw_b, raw_c, row["verification"])
        row["effective_arm"] = "C" if row["verification"]["accepted"] else "B"
        row["effective_sha256"] = hashlib.sha256(effective).hexdigest()
        row["body_changed"] = raw_b.partition(b"{")[2] != effective.partition(b"{")[2]
        row["accepted_changed"] = row["raw_changed"] and row["verification"]["accepted"]
        row["diff"] = "".join(difflib.unified_diff(raw_b.decode().splitlines(True), raw_c.decode().splitlines(True),
                                                  fromfile="B", tofile="C"))
        print(arch, name, "changed", row["raw_changed"], row["verification"], flush=True)
    write(BUILD / "verification.json", rows)


def adapter_source(name, raw):
    # Direct call после объявления из raw.c. Ограничиваем адаптер известными
    # скалярными типами пилота. Сигнатуру и тело движка не редактируем.
    header = raw.partition(b"{")[0].decode("ascii").strip()
    match = re.fullmatch(r"(\w+)\s+(?:__cdecl\s+)?" + re.escape(name) + r"\((.*)\)", header)
    if not match:
        raise ValueError(f"Неизвестный прототип {header}")
    result, params = match.groups()
    parameters = [] if params == "void" else params.split(",")
    args = []
    for slot, param in enumerate(parameters):
        arg = re.fullmatch(r"(int32_t |int64_t |uint64_t |long long unsigned int |undefined \*)\w+", param.strip())
        if not arg or slot >= 3:
            raise ValueError(f"Неизвестный параметр {param}")
        args.append(f"({arg[1].strip()})v{slot}")
    call = f"{name}({', '.join(args)})"
    body = f"{call}; return 0;" if result == "void" else f"return (uint64_t){call};"
    return ('#include "raw.c"\n__declspec(dllexport) uint64_t __cdecl compare_entry('
            'uintptr_t v0, uintptr_t v1, uintptr_t v2) { ' + body + ' }\n')


def evaluation_dir():
    # У v3 другие пути и хэш скрипта. Сохраняем её снимок и результаты вместе.
    output = BUILD / "evaluation/v4"
    helpers = [HERE / name for name in ("nonfp_pilot_types.h", "nonfp_pilot_evaluator.c", "nonfp_pilot.py")]
    frozen = {p.relative_to(ROOT).as_posix(): sha(p) for p in helpers}
    existing = output / "freeze.json"
    if existing.exists():
        if json.loads(existing.read_bytes()) != frozen:
            raise ValueError("Изменились файлы оценщика non-FP")
    else:
        write(existing, frozen)
    return output


def evaluate():
    output = evaluation_dir()
    results = []
    supported = {"cJSON_GetArraySize", "cJSON_GetStringValue", "LZ4_sizeofState",
                 "LZ4_compressBound", "LZ4_attach_dictionary"}
    for arch in ("x64", "x86"):
        env = msvc(arch)
        compiler = str(Path(env["VCTOOLSINSTALLDIR"]) / "bin/Hostx64" / arch / "cl.exe")
        folder = output / arch
        folder.mkdir(parents=True, exist_ok=True)
        includes = ["/I" + str(BUILD / "src" / p) for p in ("cjson", "lz4")]
        args = [compiler, "/nologo", "/O1", "/MD", "/std:c11", *includes,
                str(HERE / "nonfp_pilot_evaluator.c"), str(BUILD / "src/lz4/lz4.c"),
                "/Fepilot-evaluator.exe"]
        p = subprocess.run(args, env=env, cwd=folder, capture_output=True, timeout=120)
        (folder / "harness.stdout").write_bytes(p.stdout)
        (folder / "harness.stderr").write_bytes(p.stderr)
        assert p.returncode == 0, (p.stdout[-2000:], p.stderr[-1000:])
        for arm in ("A", "B", "C"):
            for project, (_, _, _, names) in PROJECTS.items():
                for name in names:
                    out = folder / arm / name
                    out.mkdir(parents=True, exist_ok=True)
                    raw = BUILD / "observations" / arm / arch / project / f"{name}.pdg"
                    code = out / "raw.c"
                    code.write_bytes(raw.read_bytes())  # Bodies/prototypes remain byte-exact.
                    args = [compiler, "/nologo", "/TC", "/std:c11", "/O1", "/MD", "/LD",
                            "/FI" + str(HERE / "nonfp_pilot_types.h"), str(code), "/Fepseudo.dll",
                            "/link", "/EXPORT:" + name]
                    p = subprocess.run(args, env=env, cwd=out, capture_output=True, timeout=60)
                    (out / "compile.stdout").write_bytes(p.stdout)
                    (out / "compile.stderr").write_bytes(p.stderr)
                    row = {"arm": arm, "arch": arch, "name": name, "raw_sha256": sha(raw),
                           "compile_link_exit": p.returncode, "differential": "unsupported",
                           "compiler_diagnostics_sha256": hashlib.sha256(p.stdout+p.stderr).hexdigest()}
                    if p.returncode == 0 and name in supported:
                        adapter = out / "adapter.c"
                        adapter.write_text(adapter_source(name, code.read_bytes()), encoding="ascii")
                        args = [*args[:args.index(str(code))], str(adapter), "/Feadapter.dll"]
                        p = subprocess.run(args, env=env, cwd=out, capture_output=True, timeout=60)
                        (out / "adapter.stdout").write_bytes(p.stdout + p.stderr)
                        if p.returncode:
                            raise RuntimeError(f"Ошибка сборки адаптера {out}")
                        binary = BUILD / "corpus" / arch / project / "pilot.dll"
                        p = subprocess.run([str(folder / "pilot-evaluator.exe"), str(binary),
                                            str(out / "adapter.dll"), name], capture_output=True, timeout=20)
                        row["differential_exit"] = p.returncode
                        row["differential"] = json.loads(p.stdout) if p.stdout else "crash-or-unavailable"
                    results.append(row)
    write(output / "evaluation.json", results)
    indexed = {(r["arch"], r["name"], r["arm"]): r for r in results}
    effective = []
    for row in json.loads((BUILD / "verification.json").read_bytes()):
        record = indexed[row["arch"], row["name"], row["effective_arm"]]
        assert row["effective_sha256"] == record["raw_sha256"]
        effective.append(record)
    write(output / "effective-evaluation.json", effective)
    print("Raw C compilation/differential evaluation complete:", len(results), "arm/case pairs", flush=True)


def collect(arm):
    summary = []
    for arch in ("x64", "x86"):
        for project, (_, _, _, names) in PROJECTS.items():
            binary = BUILD / "corpus" / arch / project / "pilot.dll"
            folder = BUILD / "observations" / arm / arch / project
            folder.mkdir(parents=True, exist_ok=True)
            run_engine(arm, binary, [redirect("iEj", folder / "exports.json")], folder / "exports-log")
            exports = json.loads((folder / "exports.json").read_bytes())
            addresses = {e["name"]: e["vaddr"] for e in exports}
            commands = []
            for name in names:
                address = addresses[name]
                commands.append(f"afn {name} @ {address:#x}")
                if arm == "C":
                    plan = json.loads((BUILD / "plans" / arch / f"{name}.json").read_bytes())
                    commands += ["e ghidra.nativemask=0", f"e ghidra.nativeaddr={address:#x}"]
                    if plan["status"] == "candidate":
                        commands.append(f'e ghidra.nativemask={plan["mask"]}')
                for channel in ("pdg", "pdgx", "afij", "afbj", "afvlj", "afsj"):
                    commands.append(redirect(f"{channel} @ {address:#x}", folder / f"{name}.{channel}"))
            run_engine(arm, binary, commands, folder / "capture-log")
            commands = [f"afn {name} @ {addresses[name]:#x}" for name in names]
            blocks = {}
            for name in names:
                blocks[name] = json.loads((folder / f"{name}.afbj").read_bytes())
                for index, block in enumerate(blocks[name]):
                    assert 0 < block["ninstr"] <= 2048
                    commands.append(redirect(f'aoj {block["ninstr"]} @ {block["addr"]:#x}',
                                             folder / f"{name}.{index}.aoj"))
            run_engine(arm, binary, commands, folder / "machine-log")
            for name in names:
                c = (folder / f"{name}.pdg").read_bytes()
                assert b"{" in c and b"}" in c, (arm, arch, name, c)
                observations = []
                for channel in ("afij", "afbj", "afvlj", "afsj", "pdgx"):
                    path = folder / f"{name}.{channel}"
                    observations.append({"channel": channel, "command": f"{channel} @ {addresses[name]:#x}",
                                         "raw_b64": base64.b64encode(path.read_bytes()).decode(),
                                         "locator": path.name, "producer": "rizin/pinned-pilot", "complete": True})
                for index, block in enumerate(blocks[name]):
                    path = folder / f"{name}.{index}.aoj"
                    observations.append({"channel": "aoj",
                                         "command": f'aoj {block["ninstr"]} @ {block["addr"]:#x}',
                                         "raw_b64": base64.b64encode(path.read_bytes()).decode(),
                                         "locator": path.name, "producer": "rizin/pinned-pilot", "complete": True})
                write(folder / f"{name}.artifacts.json", observations)
                with pilot_worker() as worker:
                    worker.begin({"binary_sha256": sha(binary), "architecture": "x86",
                                  "bits": 64 if arch == "x64" else 32, "byte_order": "little"})
                    worker.request("normalize", address=addresses[name], revision="r0", artifacts=observations)
                    stats = worker.analyze_semantics()
                    semantic = worker.semantic()
                    write(folder / f"{name}.semantic.json", semantic)
                    write(folder / f"{name}.stats.json", stats)
                row = {"arm": arm, "arch": arch, "project": project, "name": name,
                       "address": addresses[name], "c_sha256": hashlib.sha256(c).hexdigest(),
                       "warnings": c.count(b"WARNING:"), "bytes": len(c)}
                summary.append(row)
                print(arm, arch, name, "captured; C++ semantics computed", flush=True)
    write(BUILD / f"{arm}-summary.json", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "build-candidate", "plan", "verify", "evaluate",
                                         "A", "B", "C", "C-off"))
    args = parser.parse_args()
    if args.phase == "prepare":
        prepare()
    elif args.phase == "build-candidate":
        build_candidate()
    elif args.phase == "plan":
        plan_all()
    elif args.phase == "verify":
        verify_all()
    elif args.phase == "evaluate":
        evaluate()
    else:
        collect(args.phase)
