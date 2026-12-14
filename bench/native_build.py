"""Сборка доверенного native-корпуса MSVC. Результаты не запускаются."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from analyzer.native_profile import content_id, sha256_file
from analyzer.unpack import NO_WINDOW
from bench.native_artifacts import MODELS, read_bytes, write_bytes

CASES = Path(__file__).with_name("native_cases")
ARCHES = ("x86", "x64")
OPTIMIZATIONS = ("Od", "O1", "O2")


def save_json(path: Path, value: object):
    raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    if path.name in MODELS:
        write_bytes(path, raw)
    else:
        path.write_bytes(raw)


def load_json(path: Path):
    return json.loads(read_bytes(path).decode("utf-8"))


def inside(root: Path, relative: str) -> Path:
    """Манифест не может перенаправить чтение за пределы набора."""
    path = (root / relative).resolve()
    if Path(relative).is_absolute() or not path.is_relative_to(root.resolve()):
        raise ValueError(f"Путь за пределами набора: {relative}")
    return path


def expectations(path: Path) -> dict:
    value = load_json(path)
    if value.get("schema_version") != 1 or not value.get("functions"):
        raise ValueError("Неизвестный формат эталонных данных")
    names = [entry["name"] for entry in value["functions"]]
    if len(set(names)) != len(names) or any(not re.fullmatch(r"[a-zA-Z_]\w*", name) for name in names):
        raise ValueError("Некорректные имена эталонных функций")
    return value


def find_msvc(root: Path | None = None) -> Path:
    if root is not None:
        roots = [root.resolve()]
    else:
        vs = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio"
        roots = list(vs.glob("*/*/VC/Tools/MSVC/*"))
        roots.sort(key=lambda p: tuple(int(n) for n in p.name.split(".") if n.isdigit()), reverse=True)
    for candidate in roots:
        if (candidate / "bin/Hostx64/x64/cl.exe").is_file():
            return candidate
    raise FileNotFoundError("MSVC не найден; укажите --msvc-root (VC/Tools/MSVC/<версия>)")


def _tool(command: list[str], cwd: Path, env: dict, log: str, *, timeout: float = 90) -> dict:
    """Только фиксированные compiler/linker-команды, не исследуемый DLL."""
    try:
        result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=timeout,
                                creationflags=NO_WINDOW if os.name == "nt" else 0)
    except subprocess.TimeoutExpired as exc:
        (cwd / f"{log}.stdout").write_bytes(exc.stdout or b"")
        (cwd / f"{log}.stderr").write_bytes(exc.stderr or b"")
        raise RuntimeError(f"Таймаут компилятора: {log}") from exc
    (cwd / f"{log}.stdout").write_bytes(result.stdout)
    (cwd / f"{log}.stderr").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError(f"Сборка не удалась ({result.returncode}): {cwd / log}.stdout / .stderr")
    return {"argv": command, "returncode": result.returncode,
            "stdout": f"{log}.stdout", "stderr": f"{log}.stderr"}


def build_suite(out: Path, *, arches=ARCHES, optimizations=OPTIMIZATIONS, msvc_root: Path | None = None) -> dict:
    if not arches or not optimizations or set(arches) - set(ARCHES) or set(optimizations) - set(OPTIMIZATIONS):
        raise ValueError("Неизвестная/пустая матрица архитектур или оптимизаций")
    toolset = find_msvc(msvc_root)
    # Fail before creating output if a requested target toolchain is missing.
    for arch in arches:
        for name in ("cl.exe", "link.exe"):
            if not (toolset / f"bin/Hostx64/{arch}" / name).is_file():
                raise FileNotFoundError(f"Нет MSVC {arch}: {name}")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = out / "corpus.c"
    oracle = out / "expectations.json"
    source.write_bytes((CASES / source.name).read_bytes())
    oracle.write_bytes((CASES / oracle.name).read_bytes())
    expectations(oracle)
    suite = {
        "schema_version": 1, "kind": "native-build", "status": "building",
        "source": {"path": source.name, "sha256": sha256_file(source)},
        "oracle": {"path": oracle.name, "sha256": sha256_file(oracle)},
        "toolset": str(toolset), "variants": [],
        "policy": {"execute_samples": False, "crt": False, "icf": False, "lto": False,
                   "symbols": "PDB always built; supplied to analysis only in pdb track"},
    }
    try:
        for arch in dict.fromkeys(arches):
            toolbin = toolset / f"bin/Hostx64/{arch}"
            env = dict(os.environ)
            env["PATH"] = str(toolbin) + os.pathsep + env.get("PATH", "")
            # CL/_CL_ and LINK/_LINK_ can silently inject flags into otherwise fixed builds.
            for name in ("CL", "_CL_", "LINK", "_LINK_"):
                env.pop(name, None)
            version = subprocess.run([str(toolbin / "cl.exe")], capture_output=True, env=env, timeout=15)
            for opt in dict.fromkeys(optimizations):
                variant = out / f"{arch}-{opt}"
                variant.mkdir()
                compile_args = [str(toolbin / "cl.exe"), "/nologo", "/c", "/TC", "/W4", "/WX",
                                "/GS-", "/Zl", "/Z7", f"/{opt}", "/Focorpus.obj", str(source)]
                link_args = [
                    str(toolbin / "link.exe"), "/NOLOGO", "/DLL", "/NOENTRY", "/NODEFAULTLIB",
                    "/INCREMENTAL:NO", "/OPT:REF", "/OPT:NOICF", "/DEBUG:FULL", "/Brepro",
                    "/MACHINE:" + ("X86" if arch == "x86" else "X64"),
                    "/OUT:corpus.dll", "/PDB:corpus.pdb", "/PDBALTPATH:corpus.pdb",
                    "/MAP:corpus.map", "corpus.obj",
                ]
                (variant / "compiler-version.stdout").write_bytes(version.stdout)
                (variant / "compiler-version.stderr").write_bytes(version.stderr)
                commands = [_tool(compile_args, variant, env, "compile"),
                            _tool(link_args, variant, env, "link")]
                # All compiler support DLLs/executables are fingerprinted as build dependencies.
                compiler_files = {p.name: sha256_file(p) for p in sorted(toolbin.iterdir())
                                  if p.is_file() and p.suffix.lower() in (".exe", ".dll")}
                artifacts = {name: {"path": f"{variant.name}/{name}", "sha256": sha256_file(variant / name)}
                             for name in ("corpus.dll", "corpus.pdb", "corpus.map", "corpus.obj")}
                suite["variants"].append({
                    "id": variant.name, "arch": arch, "optimization": opt, "artifacts": artifacts,
                    "compiler_files": compiler_files, "commands": commands,
                })
        suite["status"] = "complete"
        suite["build_id"] = build_identity(suite)
    except Exception as exc:
        suite["status"] = "failed"
        suite["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        save_json(out / "build.json", suite)
    return suite


def build_identity(suite: dict) -> str:
    return content_id({
        "source": suite["source"]["sha256"], "oracle": suite["oracle"]["sha256"],
        "variants": [{"id": v["id"], "artifacts": {k: a["sha256"] for k, a in v["artifacts"].items()},
                      "compiler_files": v["compiler_files"],
                      "flags": [c["argv"][1:-1] for c in v["commands"]]} for v in suite["variants"]],
    })


def verify_build(root: Path) -> dict:
    suite = load_json(root / "build.json")
    if suite.get("kind") != "native-build" or suite.get("schema_version") != 1 or suite["status"] != "complete":
        raise ValueError("Набор не был успешно собран")
    if not suite["variants"] or suite.get("build_id") != build_identity(suite):
        raise ValueError("Пустая/изменённая матрица или идентификатор сборки")
    ids = set()
    for variant in suite["variants"]:
        identity = f"{variant['arch']}-{variant['optimization']}"
        if (variant["arch"] not in ARCHES or variant["optimization"] not in OPTIMIZATIONS
                or variant["id"] != identity or identity in ids):
            raise ValueError("Некорректная матрица сборки")
        ids.add(identity)
    artifacts = [suite["source"], suite["oracle"]]
    artifacts.extend(a for variant in suite["variants"] for a in variant["artifacts"].values())
    for artifact in artifacts:
        path = inside(root, artifact["path"])
        if sha256_file(path) != artifact["sha256"]:
            raise ValueError(f"Хеш артефакта изменился: {path}")
    return suite
