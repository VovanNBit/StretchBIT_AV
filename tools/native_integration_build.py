"""Независимый малый набор этапа6; MSVC /O1 x86/x64, без запуска DLL."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.native_profile import sha256_file
from bench.native_build import _tool, find_msvc


def build(out):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = Path("bench/native_cases/integration_independent.c").resolve()
    toolset = find_msvc()
    manifest = {"schema": "native-integration-independent-build-v1", "execute_samples": False,
                "source": source.relative_to(Path.cwd()).as_posix(), "source_sha256": sha256_file(source),
                "variants": []}
    for arch in ("x64", "x86"):
        folder = out / arch
        folder.mkdir()
        tools = toolset / f"bin/Hostx64/{arch}"
        env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ.get("PATH", ""))
        for key in ("CL", "_CL_", "LINK", "_LINK_"):
            env.pop(key, None)
        compile_args = [str(tools / "cl.exe"), "/nologo", "/c", "/TC", "/W4", "/WX", "/GS-", "/Zl",
                        "/O1", "/Focases.obj", str(source)]
        link_args = [str(tools / "link.exe"), "/NOLOGO", "/DLL", "/NOENTRY", "/NODEFAULTLIB",
                     "/INCREMENTAL:NO", "/OPT:NOICF", "/Brepro", "/OUT:cases.dll", "/MAP:cases.map", "cases.obj"]
        _tool(compile_args, folder, env, "compile")
        _tool(link_args, folder, env, "link")
        manifest["variants"].append({"arch": arch, "optimization": "O1",
                                    "binary": f"{arch}/cases.dll", "sha256": sha256_file(folder / "cases.dll"),
                                    "compiler_sha256": sha256_file(tools / "cl.exe"),
                                    "linker_sha256": sha256_file(tools / "link.exe"),
                                    "flags": [compile_args[1:-1], link_args[1:]]})
    (out / "build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Independent x86/x64 /O1 DLLs built, not executed.")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
