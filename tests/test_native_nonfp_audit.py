"""Регрессии на реальных наблюдениях прежнего пилота, без записи в корпус."""
import base64
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from analyzer.native_worker import NativeWorker
from tests.test_native_nonfp_pilot import worker_path

OLD = Path(__file__).resolve().parents[1] / "build/nonfp-pilot-20261214"


def replay(path, name, change):
    if not (OLD / "B-summary.json").is_file():
        pytest.skip("Нужны сохранённые наблюдения B/C пилота 14 декабря")
    row = next(r for r in json.loads((OLD / "B-summary.json").read_bytes())
               if r["arch"] == "x64" and r["name"] == name)
    root = OLD / "corpus/x64" / row["project"]
    binary = hashlib.sha256((root / "pilot.dll").read_bytes()).hexdigest()
    with NativeWorker(path) as engine:
        engine.begin(dict(binary_sha256=binary, architecture="x86", bits=64, byte_order="little"))
        for revision, arm in (("r0", "B"), ("r1", "C")):
            folder = OLD / "observations" / arm / "x64" / row["project"]
            data = json.loads((folder / f"{name}.artifacts.json").read_bytes())
            xml = next(r for r in data if r["channel"] == "pdgx")
            if change and arm == "C":
                tree = ET.fromstring(base64.b64decode(xml["raw_b64"]))
                if change == "width":
                    tree.find(".//symbol[@name='arg1']/typeref").set("name", "int32_t")
                elif change == "condition":
                    op = tree.find(".//ast/block/op")
                    op.set("code", "12" if op.get("code") == "11" else "11")
                elif change == "incoming":
                    block = tree.findall(".//blockedge")[-1]
                    block[:] = reversed(list(block))
                else:
                    code = "10" if change == "return" else "3"
                    value = tree.findall(f".//ast/block/op[@code='{code}']")[-1].findall("addr")[-1]
                    zero = tree.find(".//varnodes/addr[@space='const'][@offset='0x0'][@size='8']")
                    assert zero.get("ref") != value.get("ref")
                    value.set("ref", zero.get("ref"))
                xml["raw_b64"] = base64.b64encode(ET.tostring(tree)).decode()
            engine.request("normalize", address=row["address"], revision=revision, artifacts=data,
                           nonfp=True)
            engine.analyze_semantics(revision=revision)
            if revision == "r0":
                context = dict(binary_sha256=binary, format="pe", calling_convention="ms",
                               language="x86:LE:64:default:windows", fresh_baseline=True, pdb_loaded=False,
                               afvlj_sha256=hashlib.sha256((folder / f"{name}.afvlj").read_bytes()).hexdigest())
                plan = engine.request("plan_refinement", address=row["address"], revision=revision,
                                      policy="native-nonfp-address-v2", engine_context=context)
                assert plan["status"] == "candidate", plan["reasons"]
        return engine.verify_refinement(plan)


@pytest.mark.experiment
@pytest.mark.parametrize("name,change", [
    ("cJSON_GetStringValue", "return"), ("LZ4_attach_dictionary", "store"),
    ("cJSON_GetStringValue", "width"), ("LZ4_attach_dictionary", "width"),
    ("cJSON_GetStringValue", "condition"), ("LZ4_attach_dictionary", "incoming"),
    ("cJSON_GetStringValue", None), ("LZ4_attach_dictionary", None),
])
def test_real_nonfp_mutation(name, change):
    result = replay(worker_path(), name, change)
    assert result["accepted"] is (change is None), result
    if change:
        assert result["reason"] == ("argument-carrier-type-mismatch" if change == "width"
                                    else "effects-changed-or-unsupported")
