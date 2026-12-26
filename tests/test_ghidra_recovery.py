"""Локальная сборка Ghidra читает только данные. Образцы никогда не запускаются."""
import json
import os
import subprocess

import pytest

from analyzer import rizin
from analyzer.native_controller import NativeController, RECOVERY, STANDARD
from analyzer.native_tasks import Cancellation
from analyzer.unpack import Node
from dev_tools.decompiler.build_native_bridge import ROOT

pytestmark = [pytest.mark.native,
              pytest.mark.skipif(not rizin.recovery_available(), reason="нужна сборка ghidra-recovery")]


def decode(tmp_path, raw, budget=0, *, recovery_only=False):
    p = tmp_path / "input.bin"
    p.write_bytes(bytes.fromhex(raw))
    sdk = rizin.RECOVERY_SDK
    cwd = sdk / "bin"
    env = dict(os.environ, RZ_NOPLUGINS="1")
    env["PATH"] = os.pathsep.join((str(cwd), str(sdk / "lib"), env["PATH"]))
    commands = [f'L "{rizin.RECOVERY_PLUGIN.as_posix()}"',
                f'e ghidra.sleighhome="{rizin.RECOVERY_SLEIGH.as_posix()}"',
                "e ghidra.lang=x86:LE:32:default:windows", "af @ 0x1000", "pdgj @ 0x1000",
                "e ghidra.recover=true", f"e ghidra.partiallimit={budget}", "pdgj @ 0x1000",
                "e ghidra.recover=false", "e ghidra.partiallimit=0", "pdgj @ 0x1000"]
    if recovery_only:
        commands = commands[:4] + commands[5:8]
    result = subprocess.run([cwd / "rizin.exe", "-NN", "-q", "-a", "x86", "-b", "32", "-m", "0x1000",
                             "-e", "scr.color=0", "-e", "pdb.autoload=0", "-c", "; ".join(commands), p],
                            cwd=cwd, env=env, capture_output=True, timeout=30, check=True)
    rows = [json.loads(row) for row in result.stdout.splitlines() if row.strip()]
    if recovery_only:
        assert len(rows) == 1
        return rows[0]
    before, after, reset = rows
    assert before.get("code") == reset.get("code") and before.get("errors") == reset.get("errors")
    return before, after


@pytest.mark.parametrize("end", ["b8 2a 00 00 00 c3", "85 c0 74 01 40 c3"])
def test_long_fallthrough_ending_in_control_flow_is_not_cut(tmp_path, end):
    old, new = decode(tmp_path, "40 " * 600 + end)
    assert new["code"] == old["code"] and "Partial result" not in new["code"]


def test_proven_overflow_preserves_partial_listing_and_diagnostic(tmp_path):
    # Только восстановление. Обычный проход здесь строил бы 100 000 инструкций.
    new = decode(tmp_path, "40 " * 100001 + "c3", recovery_only=True)
    assert "Partial result: Flow exceeded maximum allowable instructions" in new["code"]
    assert "Retried with a 256 instruction budget" in new["code"]
    assert "halt_missing(" in new["code"] and "halt_baddata(" not in new["code"]


@pytest.mark.parametrize("prefix,addresses", [
    ("85 c0 74 01", ("1005", "1004")), ("85 c0 74 02 eb 01", ("1007", "1006"))])
def test_overlap_in_either_discovery_order(tmp_path, prefix, addresses):
    old, new = decode(tmp_path, prefix + " b8 90 90 90 90 c3")
    assert ("overlaps instruction" in old["code"]) == (addresses[0] == "1005")
    assert new["code"].count("overlaps instruction") == 1
    assert all("0x0000" + addr in new["code"] for addr in addresses)
    assert "offset +1 of 5 bytes" in new["code"]
    assert old["code"].split("\nvoid ")[1] == new["code"].split("\nvoid ")[1]


def test_touching_instruction_intervals_are_disjoint(tmp_path):
    old, new = decode(tmp_path, "85 c0 74 05 b8 90 90 90 90 c3")
    assert old["code"] == new["code"] and "overlaps instruction" not in new["code"]


def test_budget_does_not_invent_invalid_bytes_or_overlap(tmp_path):
    _, cut = decode(tmp_path, "85 c0 74 01 b8 90 90 90 90 c3", 3)
    assert "halt_missing(" in cut["code"] and "Some flow is truncated" in cut["code"]
    assert "halt_baddata(" not in cut["code"] and "overlaps instruction" not in cut["code"]
    _, denied = decode(tmp_path, "b8 2a 00 00 00 c3", 100001)
    assert "budget exceeds engine limit" in denied["errors"][0]


def test_retry_for_wrapping_stack_input_preserves_read(tmp_path):
    old, new = decode(tmp_path, "0f b6 04 24 03 44 24 fd c3")
    assert "Overlapping input varnodes" in old["errors"][0]
    code = new["code"]
    assert "Partial result: Overlapping input" in code
    assert "stack:0x0/1(return address)" in code and "stack:0xfffffffd/4" in code
    assert "unaff_retaddr +" in code and "*(int32_t *)" in code


def test_nonwrapping_stack_input_is_unchanged(tmp_path):
    old, new = decode(tmp_path, "0f b6 04 24 03 44 24 fc c3")
    assert old["code"] == new["code"] and "Partial result" not in new["code"]


def test_other_failures_remain_errors(tmp_path):
    old, new = decode(tmp_path, "8b 44 24 fd 03 04 24 c3")
    assert old["errors"] == new["errors"] and not new.get("code")


@pytest.mark.parametrize("bits,addr", [(32, 0x10001173), (64, 0x180001084)])
def test_gui_engine_switch_on_fixture(bits, addr):
    arch = "x86" if bits == 32 else "x64"
    image = ROOT / "reports/native/engine-integration/iteration2/build-r1" / arch / "cases.dll"
    if not image.is_file():
        pytest.skip(f"нужна локальная cases.dll для {arch}")
    node = Node("cases", "function", owner=str(image), ref=hex(addr), native_sha256=rizin.sha256_file(image))
    c = NativeController(max_entries=0)
    try:
        old = c.render(node, STANDARD, Cancellation())
        text, lang, note = c.render(node, RECOVERY, Cancellation())
        assert lang == "c" and text.strip() and "Код Ghidra" in note
        assert c._engine.recovery and c._engine.cmd("e ghidra.recover").strip() == "true"
        assert c.render(node, STANDARD, Cancellation()) == old
    finally:
        c.clear()
