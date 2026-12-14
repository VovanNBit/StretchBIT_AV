"""Нативные независимые декодеры; annotated fixtures, не consensus-as-accuracy."""
import json
import os
from pathlib import Path

import pytest

from analyzer.native_model import ImageContext, ObservationModel
from analyzer.native_worker import NativeWorker, NativeWorkerError
from bench.native_accuracy import decoder_fixture_score, decoder_rows, scalar_score, set_score
from bench.native_pdb import inspect_pdb, msf_streams
from tests.test_native_model import artifact

ORACLES = json.loads(Path("bench/native_cases/decoder_oracles.json").read_text(encoding="utf-8"))["cases"]
WORKER = Path("build/analysis-worker-decoders/analysis-worker.exe")


@pytest.fixture
def observer():
    path = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER", WORKER))
    if os.name != "nt" or not path.is_file():
        pytest.skip("Build native decoder worker")
    with NativeWorker(path) as worker:
        if "decoders" not in worker.hello:
            pytest.skip("Worker build has no independent decoders")
        yield worker


def decode(worker, oracle, *, revision="r0"):
    worker.begin(ImageContext("a" * 64, "x86", oracle["bits"], "little"))
    raw = bytes.fromhex(oracle["hex"])
    # One deliberately coarse aoj row: native decoders find their OWN boundaries.
    worker.normalize(4096, [artifact("aoj", [{"addr": 4096, "size": len(raw), "bytes": raw.hex()}])],
                     revision=revision)
    worker.observe_x86(4096, revision=revision)
    worker.request("validate")
    model = worker.export()
    ObservationModel.from_dict(model).validate()
    return model


@pytest.mark.parametrize("oracle", ORACLES, ids=[o["name"] for o in ORACLES])
def test_annotated_decoder_fixtures(observer, oracle):
    model = decode(observer, oracle)
    for engine in ("zydis", "capstone"):
        rows = decoder_rows(model, engine)
        if oracle.get("expect_unknown"):
            assert rows[4096]["state"] == "unknown"
            continue
        score = decoder_fixture_score(oracle, rows)
        assert score["instruction_lengths"]["accuracy"] == 1
        assert score["mnemonics"]["accuracy"] == 1
        assert score["instruction_boundaries"]["precision"] == 1
        assert score["instruction_boundaries"]["recall"] == 1
        if score["cfg"]:
            assert score["cfg"]["false_positive"] == score["cfg"]["false_negative"] == 0
        first = rows[4096]
        if "repeat" in oracle:
            assert first["repeat"] is oracle["repeat"]
        if "lock" in oracle:
            assert first["lock"] is oracle["lock"]
        if engine == "zydis" and "mandatory_prefix" in oracle:
            assert any(p["byte"] == oracle["mandatory_prefix"] and p["role"] == "mandatory"
                       for p in first["prefix_roles"])
        if "memory" in oracle:
            memory = next(o for o in first["operands"] if o.get("kind") == "mem")
            for key, value in oracle["memory"].items():
                assert memory[key] == value
        for forbidden in oracle.get("forbidden_writes", []):
            assert forbidden not in first["register_writes"]
        for offset, target in oracle.get("targets", {}).items():
            assert rows[4096 + int(offset)]["branch_target"] == 4096 + target


def test_mandatory_f3_esil_claim_is_observed_not_rewritten(observer):
    observer.begin(ImageContext("a" * 64, "x86", 64, "little"))
    items = [artifact("aoj", [{"addr": 4096, "bytes": "f3410f6f0488", "size": 6,
                              "esil": "rcx,4,*,r8,+,[16],xmm0,=,rcx,--=,rcx,?{,5,GOTO,}"}])]
    observer.normalize(4096, items)
    before = observer.export()
    observer.observe_x86(4096)
    after = observer.export()
    assert any(i["code"] == "mandatory-f3-repetition-claim" for i in after["issues"])
    old_facts = {f["id"]: f for f in before["facts"]}
    assert {f["id"]: f for f in after["facts"] if f["id"] in old_facts} == old_facts
    old_sources = {s["id"]: s for s in before["sources"]}
    assert {s["id"]: s for s in after["sources"] if s["id"] in old_sources} == old_sources


def test_observer_history_restore_and_missing_inputs(observer):
    oracle = ORACLES[0]
    decode(observer, oracle)
    before = observer.export()
    observer.request("restore", model=before)
    observer.normalize(4096, [artifact("aoj", [{"addr": 4096, "bytes": "90", "size": 1}])], revision="r1")
    observer.observe_x86(4096, revision="r1")
    data = observer.export()
    reference = ObservationModel.from_dict(data)
    assert observer.semantic("r0") == reference.semantic_dict("r0")
    assert all(f["history"][0]["revision"] == "r0" for f in data["facts"] if f["id"] in {
        f["id"] for f in before["facts"]})
    with pytest.raises(NativeWorkerError, match="immutable"):
        observer.observe_x86(4096, revision="r0")
    assert observer.export() == data


def test_ambiguous_bytes_preserve_both_claims(observer):
    observer.begin(ImageContext("a" * 64, "x86", 64, "little"))
    observer.normalize(4096, [artifact("aoj", [{"addr": 4096, "bytes": "90", "size": 1}]),
                              artifact("aoj", [{"addr": 4096, "bytes": "c3", "size": 1}], command="aoj conflict")])
    observer.observe_x86(4096)
    model = observer.export()
    assert any(i["code"] == "observer-input-byte-conflict" for i in model["issues"])
    fact = next(f for f in model["facts"] if f["predicate"] == "bytes")
    assert len(fact["history"][0]["claims"]) == 2
    assert not decoder_rows(model, "zydis")  # No winner decoded.


def test_no_input_is_unknown_coverage_not_negative_evidence(observer):
    observer.begin(ImageContext("a" * 64, "x86", 64, "little"))
    result = observer.observe_x86(4096)
    assert result["instructions"] == 0
    availability = next(f for f in observer.export()["facts"] if f["predicate"] == "decoder.availability")
    assert availability["history"][0]["claims"][0]["value"]["sampled_bytes"] == 0


def test_real_aoj_operand_contradiction_is_not_hidden_as_representation(observer):
    observer.begin(ImageContext("a" * 64, "x86", 64, "little"))
    observer.normalize(4096, [artifact("aoj", [{
        "addr": 4096, "bytes": "4889d8", "size": 3, "mnemonic": "mov",
        "opex": {"operands": [{"type": "reg", "value": "r10", "nbits": 64},
                             {"type": "reg", "value": "rbx", "nbits": 64}]}}])])
    observer.observe_x86(4096)
    comparison = next(f for f in observer.export()["facts"] if f["predicate"] == "decoder.aoj-comparison")
    value = comparison["history"][0]["claims"][0]["value"]
    assert value["zydis"]["fields"]["operands"] == "contradiction"
    assert value["capstone"]["fields"]["operands"] == "contradiction"


def test_gaps_do_not_become_invented_code(observer):
    observer.begin(ImageContext("a" * 64, "x86", 64, "little"))
    observer.normalize(4096, [artifact("aoj", [{"addr": 4096, "bytes": "90", "size": 1},
                                              {"addr": 8192, "bytes": "c3", "size": 1}])])
    result = observer.observe_x86(4096)
    assert result["regions"] == 2
    for engine in ("zydis", "capstone"):
        assert set(decoder_rows(observer.export(), engine)) == {4096, 8192}


def test_other_architecture_is_explicitly_unavailable(observer):
    observer.begin(ImageContext("a" * 64, "arm", 32, "little"))
    result = observer.observe_x86(4096)
    assert result["supported"] is False


def test_metrics_do_not_drop_unknowns_or_invent_empty_precision():
    assert scalar_score({"a": 1, "b": 2}, {"a": 1})["accuracy"] == 0.5
    assert scalar_score({"a": 1, "b": 2}, {"a": 1})["unknown"] == 1
    assert set_score([], [])["precision"] is None


def test_pdb_declarations_and_procedure_extents_are_independent():
    path = Path("reports/native/stage12-20261210/build/x64-O2/corpus.pdb")
    if not path.is_file():
        pytest.skip("Controlled PDB artifact not available")
    data = inspect_pdb(path)
    assert data["functions"]["weighted_value"]["arguments"] == ["float64", "float64", "int32"]
    assert data["functions"]["choose_min"]["argument_count"] == 2
    assert data["procedures"]["sum_values"]["code_size"] > 0
    assert data["procedures"]["choose_min"]["parameter_symbols"] == 2
    assert data["complete_pdb_reader"] is False


@pytest.mark.parametrize("raw", [b"", b"bad", b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"])
def test_corrupt_pdb_is_rejected(raw):
    with pytest.raises(ValueError):
        msf_streams(raw)
