import hashlib
import json
from pathlib import Path

import pytest

from analyzer.native_profile import sha256_file
from bench.native_build import load_json, save_json
from bench.native_observe import compare_observations, observe_suite


def transcript(root: Path, *, partial=False):
    root.mkdir()
    directory = root / "x64-O2-none"
    directory.mkdir()
    values = [
        ("afij @ 0x1000", [{"offset": 4096, "name": "probe", "bits": 64, "size": 1}]),
        ("afbj @ 0x1000", [{"addr": 4096, "size": 1, "ninstr": 1}]),
        ("aoj 1 @ 0x1000", [{"addr": 4096, "size": 1, "bytes": "c3", "rzil": {"opcode": "empty"}}]),
        ("pdgj @ 0x1000", {"code": "void probe(void) {}", "annotations": []}),
        ("pdgx @ 0x1000", '<result><function><function name="probe" size="1"><addr space="ram" offset="0x1000"/>'
         '<ast><block index="0"><rangelist><range space="ram" first="0x1000" last="0x1000"/></rangelist>'
         '<op code="10"><seqnum space="ram" offset="0x1000" uniq="0x1"/><void/></op>'
         '</block></ast></function></function></result>'),
    ]
    commands = []
    for index, (command, value) in enumerate(values):
        raw = value.encode() if isinstance(value, str) else json.dumps(value).encode()
        name = f"{index}.stdout"
        (directory / name).write_bytes(raw)
        commands.append({"command": command, "stdout": name, "status": "complete",
                         "sha256": hashlib.sha256(raw).hexdigest(),
                         "partial": partial and index == 2})
    case = {"id": directory.name, "binary_sha256": "1"*64, "arch": "x64", "commands": commands,
            "functions": [{"name": "probe", "address": 4096}]}
    save_json(directory / "case.json", case)
    save_json(root / "summary.json", {
        "kind": "native-measurement", "schema_version": 1, "build_id": "build",
        "measurement_id": "measurement", "cases": [case],
        "environment": {"rizin_version": "test", "engine": {"sha256": "test-engine"}},
    })
    return directory


def test_offline_observation_does_not_open_engine_or_change_transcript(tmp_path, monkeypatch):
    import subprocess
    before = tmp_path / "input"
    transcript(before)
    digests = {p: sha256_file(p) for p in before.rglob("*") if p.is_file()}

    def forbidden(*_args, **_kwargs):
        pytest.fail("Offline observer attempted to open a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    first, second = tmp_path / "first", tmp_path / "second"
    report = observe_suite(before, first)
    observe_suite(before, second, previous=first)
    assert report["functions"] == 1 and report["engine_commands_added"] == 0
    assert compare_observations(first, second)["same_normalized_facts"]
    assert digests == {p: sha256_file(p) for p in before.rglob("*") if p.is_file()}
    history = load_json(second / "x64-O2-none/observation.json")["history"]
    assert set(history) == {"unchanged"}


def test_altered_raw_artifact_is_rejected(tmp_path):
    root = tmp_path / "input"
    case = transcript(root)
    (case / "0.stdout").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="hash changed"):
        observe_suite(root, tmp_path / "out")


def test_partial_instruction_artifact_does_not_invent_instruction(tmp_path):
    root = tmp_path / "input"
    transcript(root, partial=True)
    report = observe_suite(root, tmp_path / "out")
    case = report["cases"][0]
    assert case["entities"].get("instruction", 0) == 0
    assert case["issues_by_code"]["partial-artifact"] == 1
    assert case["metric_readiness"]["cfg_accuracy"] is None


def test_corrupt_previous_model_history_is_rejected(tmp_path):
    root = tmp_path / "input"
    transcript(root)
    out = tmp_path / "first"
    observe_suite(root, out)
    (out / "x64-O2-none/model.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="model hash"):
        observe_suite(root, tmp_path / "second", previous=out)


def test_switch_cases_are_normalized_without_inventing_default_target():
    from analyzer.native_model import ImageContext
    from analyzer.native_normalize import Artifact, normalize_function
    payload = [{"addr": 4096, "size": 2, "ninstr": 1, "switch_op": {
        "def_val": 0, "cases": [{"value": 7, "jump": 8192}, {"value": 8, "jump": 8192}]}}]
    model = normalize_function(ImageContext("1"*64, "x86", 64), 4096,
                               [Artifact("afbj", "afbj @ 0x1000", json.dumps(payload).encode())])
    edges = [e for e in model.entities.values() if e.kind == "edge"]
    assert len(edges) == 2
    assert {e.anchor["to"] for e in edges} == {8192}  # def_val is NOT a default branch address
