"""Проверка изолированного плагина на двух маленьких DLL из корпуса. GUI его не загружает."""
import json
import os
import subprocess

import pytest

from dev_tools.decompiler.build_native_bridge import ROOT, digest

SDK = ROOT / "build/native-bridge-20261214"
PREFIX = SDK / "prefix"
STOCK = PREFIX / "lib/rizin/plugins/core_ghidra.dll"
PARTIAL = ROOT / "build/ghidra-flow-check/obj/core_ghidra.dll"


def _read_functions(plugin, image, address, limits):
    cwd = PREFIX / "bin"
    env = dict(os.environ, RZ_NOPLUGINS="1")
    env["PATH"] = os.pathsep.join((str(cwd), str(PREFIX / "lib"), env["PATH"]))
    sleigh = STOCK.parent / "rz_ghidra_sleigh"
    commands = [f'L "{plugin.as_posix()}"', f'e ghidra.sleighhome="{sleigh.as_posix()}"', "aaa"]
    for limit in limits:
        if limit is not None:
            commands.append(f"e ghidra.partiallimit={limit}")
        commands.append(f"pdgj @ {address:#x}")
    output = subprocess.run([cwd / "rizin.exe", "-NN", "-q", "-e", "scr.color=0", "-e", "pdb.autoload=0",
                             "-e", "bin.relocs.apply=true", "-c", "; ".join(commands), image],
                            cwd=cwd, env=env, capture_output=True, timeout=60, check=True)
    return [json.loads(line) for line in output.stdout.splitlines() if line.strip()]


@pytest.mark.experiment
@pytest.mark.skipif(not PARTIAL.is_file() or not STOCK.is_file(), reason="нужна отдельная сборка Ghidra")
@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_partial_is_opt_in_marked_bounded_and_resettable(arch):
    image = ROOT / "reports/native/engine-integration/iteration2/build-r1" / arch / "cases.dll"
    if not image.is_file() or not (SDK / "engine-smoke.json").is_file():
        pytest.skip(f"нужны локальные cases.dll и engine-smoke.json для {arch}")
    evidence = json.loads((SDK / "engine-smoke.json").read_bytes())
    case = next(row for row in evidence["cases"] if row["variant"] == arch)
    assert digest(image) == case["binary_sha256"]
    assert digest(STOCK) == evidence["plugin_sha256"]
    expected, = _read_functions(STOCK, image, case["address"], [None])
    normal, cut, rejected, reset = _read_functions(PARTIAL, image, case["address"], [None, 2, 100001, 0])
    assert normal["code"] == reset["code"] == expected["code"]
    assert "halt_baddata(" not in normal["code"]
    assert "Some flow is truncated" in cut["code"] and "halt_baddata(" in cut["code"]
    assert any("budget exceeds engine limit" in error for error in rejected["errors"])
