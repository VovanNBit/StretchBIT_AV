"""Отдельная non-FP policy: address-use != source pointer/layout."""
import copy
import os
from pathlib import Path

import pytest

from analyzer.native_worker import NativeWorker, artifact_envelope
from tests.test_native_integration import engine_context
from tests.test_native_model import CONTEXT, artifact, fixture
from tests.test_native_semantics import flow_xml


def worker_path():
    root = Path(__file__).resolve().parents[1]
    path = Path(os.environ.get("STRETCHBIT_NONFP_WORKER", root / "build/nonfp-61-63/worker/analysis-worker.exe"))
    if not path.is_file() and "STRETCHBIT_NONFP_WORKER" not in os.environ:
        pytest.skip("Соберите отдельный worker в build/nonfp-61-63/worker")
    assert path.is_file()
    return path


@pytest.fixture
def worker():
    with NativeWorker(worker_path()) as value:
        assert value.hello.get("nonfp_refinement") == "ordered-ssa-v2"
        value.begin(CONTEXT)
        yield value


def normalize(worker, observations, revision="r0"):
    worker.request("normalize", address=4096, nonfp=True, revision=revision,
                   artifacts=[artifact_envelope(a) for a in observations])


def rows(*, type_name="int64_t", displacement=4, machine="8b4104", name="probe"):
    xml = flow_xml(code=1, location=8, parameter_type=type_name).replace(
        b"</varnodes>", f'<addr space="const" offset="{displacement}" size="8" ref="4"/>'
        '<addr space="unique" offset="100" size="8" ref="5"/></varnodes>'.encode())
    xml = xml.replace(
        b'<op code="1"><seqnum offset="4096" uniq="1"/><addr ref="2"/><addr ref="1"/></op>',
        b'<op code="19"><seqnum offset="4096" uniq="1"/><addr ref="5"/><addr ref="1"/><addr ref="4"/></op>'
        b'<op code="2"><seqnum offset="4097" uniq="3"/><addr ref="2"/><spaceid name="ram"/><addr ref="5"/></op>')
    result = [a for a in fixture() if a.channel in {"afbj", "aoj"}]
    result = [a for a in result if a.channel != "aoj"] + [
        artifact("aoj", [{"addr": 4096, "size": 3, "bytes": machine, "type": "mov"}])]
    return result + [artifact("afij", [{"offset": 4096, "name": name, "bits": 64, "size": 4}]),
                     artifact("afsj", {"ret": "void", "cc": "ms", "args": []}),
                     artifact("afvlj", {"reg": [{"name": "arg", "arg": True, "type": "int64_t",
                                                "storage": {"type": "reg", "reg": "rcx"}}]}),
                     artifact("pdgx", xml)]


def plan_for(worker, observations, context=None):
    normalize(worker, observations)
    worker.analyze_semantics()
    return worker.request("plan_refinement", address=4096, revision="r0",
                          policy="native-nonfp-address-v2",
                          engine_context=context or engine_context(observations))


def test_nonfp_policy_keeps_fp_policy_separate(worker):
    plan = plan_for(worker, rows())
    assert plan["schema"] == "native-nonfp-refinement-v2"
    assert plan["policy"] == "native-nonfp-address-v2"
    assert plan["status"] == "candidate", plan
    assert plan["mask"] == 1 and len(plan["actions"]) == 1
    assert plan["source_type_asserted"] is False
    assert plan["source_arity_asserted"] is False
    assert worker.plan_refinement(4096, engine_context(rows()))["status"] == "abstain"
    normalize(worker, rows(type_name="undefined8"), revision="r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["accepted"]


@pytest.mark.parametrize("change", ["bytes", "address", "name", "forged-plan"])
def test_nonfp_verifier_rejects_unrelated_or_forged_changes(worker, change):
    plan = plan_for(worker, rows())
    assert plan["schema"] == "native-nonfp-refinement-v2"
    assert plan["policy"] == "native-nonfp-address-v2"
    assert plan["status"] == "candidate", plan
    options = {"bytes": {"machine": "8b4108"}, "address": {"displacement": 8},
               "name": {"name": "changed"}, "forged-plan": {}}[change]
    normalize(worker, rows(type_name="undefined8", **options), revision="r1")
    worker.analyze_semantics(revision="r1")
    if change == "forged-plan":
        plan = copy.deepcopy(plan)
        plan["mask"] = 2
    assert worker.verify_refinement(plan)["accepted"] is False


@pytest.mark.parametrize(("key", "value"), [("pdb_loaded", True), ("fresh_baseline", False),
                                            ("afvlj_sha256", "0" * 64), ("calling_convention", "cdecl")])
def test_nonfp_refuses_untrusted_context(worker, key, value):
    observations = rows()
    context = engine_context(observations)
    context[key] = value
    result = plan_for(worker, observations, context)
    assert result["status"] == "abstain"
    assert result["reasons"] == ["variable-snapshot-hash-mismatch" if key == "afvlj_sha256"
                                 else "unsupported-or-untrusted-engine-context"]


@pytest.mark.parametrize("change", ["no-machine", "incomplete", "opaque", "no-address-use"])
def test_nonfp_refuses_missing_or_unsupported_evidence(worker, change):
    observations = rows()
    xml = next(a.raw for a in observations if a.channel == "pdgx")
    if change == "no-machine":
        observations = [a for a in observations if a.channel != "aoj"]
    else:
        if change == "opaque":
            xml = xml.replace(b'<op code="19">', b'<op code="9">')
        elif change == "no-address-use":
            xml = flow_xml(code=1, location=8, parameter_type="int64_t")
        observations = [a for a in observations if a.channel != "pdgx"] + [
            artifact("pdgx", xml, complete=change != "incomplete")]
    result = plan_for(worker, observations)
    assert result["status"] == "abstain"
    assert result["reasons"] == [{"no-machine": "missing-machine-bytes", "incomplete": "incomplete-ghidra-snapshot",
                                  "opaque": "non-leaf-or-opaque-function",
                                  "no-address-use": "no-proven-parameter-address-use"}[change]]


@pytest.mark.parametrize("kind", ["int32_t", "double", "undefined4", "void", "struct_unverified"])
def test_nonfp_width_and_class_before_and_after(worker, kind):
    result = plan_for(worker, rows(type_name=kind))
    assert result["reasons"] == ["argument-carrier-type-mismatch"]
    worker.begin(CONTEXT)
    plan = plan_for(worker, rows())
    normalize(worker, rows(type_name=kind), "r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["reason"] == "argument-carrier-type-mismatch"


def test_nonfp_requires_new_revision_and_ordered_input(worker):
    original = rows()
    worker.normalize(4096, original)
    worker.analyze_semantics()
    result = worker.request("plan_refinement", address=4096, revision="r0",
                            policy="native-nonfp-address-v2", engine_context=engine_context(original))
    assert result["reasons"] == ["unsupported-or-missing-ordered-ssa"]
    worker.begin(CONTEXT)
    plan = plan_for(worker, original)
    assert worker.verify_refinement(plan, revision="r0")["reason"] == "distinct-candidate-revision-required"


@pytest.mark.parametrize("size,pointee,stride,accepted", [
    (8, "undefined", 1, True), (4, "undefined", 1, False),
    (8, "undefined8", 1, False), (8, "undefined", 4, False),
])
def test_nonfp_only_unit_byte_address_carrier(worker, size, pointee, stride, accepted):
    plan = plan_for(worker, rows())
    observations = rows()
    xml = observations[-1].raw.replace(
        b'<typeref name="int64_t"/>',
        f'<type name="" size="{size}" metatype="ptr"><typeref name="{pointee}"/></type>'.encode())
    xml = xml.replace(b"</varnodes>", f'<addr space="const" offset="{stride}" size="8" ref="6"/>'
                      '</varnodes>'.encode()).replace(b'code="19"', b'code="65"').replace(
                          b'<addr ref="4"/></op>', b'<addr ref="4"/><addr ref="6"/></op>')
    normalize(worker, observations[:-1] + [artifact("pdgx", xml)], "r1")
    worker.analyze_semantics(revision="r1")
    result = worker.verify_refinement(plan)
    assert result["accepted"] is accepted, result
    if not accepted:
        assert result["reason"] == ("argument-carrier-type-mismatch" if stride == 1
                                    else "memory-contract-changed-or-unsupported")


def test_nonfp_cyclic_load_paths_widen_without_layout_claim(worker):
    from tests.test_native_semantics import flow_fact
    xml = rows()[-1].raw.replace(b"</varnodes>", b"""
        <addr space="unique" offset="101" size="8" ref="6"/>
        <addr space="unique" offset="102" size="8" ref="7"/>
        <addr space="register" offset="16" size="8" ref="8" input="true"/></varnodes>""")
    xml = xml.replace(b'<op code="10">', b"""
        <op code="60"><seqnum offset="4098" uniq="4"/><addr ref="6"/><addr ref="2"/><addr ref="7"/></op>
        <op code="2"><seqnum offset="4098" uniq="5"/><addr ref="7"/><spaceid name="ram"/><addr ref="6"/></op>
        <op code="10">""")
    xml = xml.replace(b'<op code="60">', b'</block><block index="1"><op code="60">').replace(
        b'</ast>', b'<blockedge index="1"><edge end="0" rev="0"/><edge end="1" rev="0"/></blockedge></ast>')
    normalize(worker, [artifact("pdgx", xml)])
    o = flow_fact(worker, "nonfp.observer")
    assert o["applied"] is False and o["status"] == "bounded" and o["rounds"] < 32
    assert o["entries"][1]["read"] is False
    assert o["regions"][0]["end_exclusive"] == 12 and not o["regions"][0]["layout_proven"]
    assert len(o["regions"]) == 1
    address = o["memory"][1]["address"]
    assert address["unknown"] and address["ambiguous"]
    assert [p["byte_offsets"] for p in address["paths"]] == [[4, 0], [4, 0, 0], [4, 0, 0, 0]]


@pytest.mark.parametrize("code,label", [(17, "zero"), (18, "sign")])
def test_nonfp_return_extension_observed(worker, code, label):
    from tests.test_native_semantics import flow_fact
    xml = flow_xml(location=8, code=code).replace(b'offset="8" size="8" ref="1"', b'offset="8" size="4" ref="1"')
    normalize(worker, [artifact("pdgx", xml)])
    ret = flow_fact(worker, "nonfp.observer")["returns"][0]
    assert (ret["width"], ret["extension"], ret["from_bytes"]) == (8, label, 4)


@pytest.mark.parametrize("location,eligible", [(8, True), (24, False)])
def test_nonfp_callee_requires_matching_abi(worker, location, eligible):
    from tests.test_native_semantics import flow_fact
    normalize(worker, [artifact("pdgx", flow_xml(call_target=8192, location=8))])
    callee = artifact("pdgx", flow_xml(entry=8192, location=location, code=1, parameter_type="int64_t"))
    worker.request("normalize", address=8192, revision="r0", nonfp=True, artifacts=[artifact_envelope(callee)])
    worker.analyze_semantics()
    caller = next(e["id"] for e in worker.export()["entities"]
                  if e["kind"] == "function" and e["anchor"]["address"] == 4096)
    call = flow_fact(worker, "semantics.calls", function=caller)[0]
    assert ("callee_observation" in call) is eligible
    if eligible:
        assert call["callee_observation"]["return_width_bytes"] == 8
        assert not call["callee_observation"]["complete_effects"]


def test_rejected_candidate_and_warning_replacement_always_deliver_baseline():
    from dev_tools.experiments.nonfp_pilot import select_result
    original = b"// WARNING: old\nint f(){return 1;}"
    raw = b"// WARNING: old\nint f(){return 0;}"
    refused = {"accepted": False, "reason": "effects-changed-or-unsupported"}
    assert select_result(original, raw, refused) == (refused, original)
    for candidate in (raw.replace(b"old", b"new"), raw + b"\n// WARNING: old"):
        decision, result = select_result(original, candidate, {"accepted": True})
        assert decision == {"accepted": False, "reason": "new-or-replaced-warning"}
        assert result == original


def test_adapter_uses_actual_prototype():
    from dev_tools.experiments.nonfp_pilot import adapter_source
    source = adapter_source("sample", b"void sample(undefined *arg1, int64_t arg2)\n{}")
    assert '#include "raw.c"' in source and "sample((undefined *)v0, (int64_t)v1)" in source
    with pytest.raises(ValueError):
        adapter_source("sample", b"void sample(custom_type arg1) {}")


@pytest.mark.parametrize("change", ["return", "store", "width-return", "width-store"])
def test_audit_mutations_without_local_corpus(worker, change):
    """Те же четыре искажения для чистого checkout с собранным worker."""
    data = rows()
    xml = data[-1].raw.replace(b"</varnodes>", b'<addr space="const" offset="0" size="8" ref="6"/></varnodes>')
    if "store" in change:
        xml = xml.replace(b'<op code="10">', b'<op code="3"><seqnum offset="4098" uniq="4"/>'
                          b'<void/><spaceid name="ram"/><addr ref="5"/><addr ref="2"/></op><op code="10">')
    plan = plan_for(worker, data[:-1] + [artifact("pdgx", xml)])
    assert plan["status"] == "candidate"
    if change.startswith("width"):
        altered = xml.replace(b'name="int64_t"', b'name="int32_t"')
    else:
        key = b'<addr ref="5"/>' if change == "store" else b'<addr ref="1"/>'
        altered = xml.replace(key + b'<addr ref="2"/></op>', key + b'<addr ref="6"/></op>')
    assert altered != xml
    normalize(worker, data[:-1] + [artifact("pdgx", altered)], "r1")
    worker.analyze_semantics(revision="r1")
    result = worker.verify_refinement(plan)
    assert not result["accepted"]
    assert result["reason"] == ("argument-carrier-type-mismatch" if "width" in change
                                else "effects-changed-or-unsupported")


@pytest.mark.parametrize("scale,offset", [(1, 4), (4, 16), (0, None), (0x40000000, None)])
def test_observer_byte_ranges_do_not_imply_struct_layout(worker, scale, offset):
    from tests.test_native_semantics import flow_fact
    xml = rows()[-1].raw.replace(b"</varnodes>", f'<addr space="const" offset="{scale}" size="8" ref="6"/>'
                                '</varnodes>'.encode()).replace(b'code="19"', b'code="65"').replace(
                                    b'<addr ref="4"/></op>', b'<addr ref="4"/><addr ref="6"/></op>')
    normalize(worker, [artifact("pdgx", xml)])
    observer = flow_fact(worker, "nonfp.observer")
    if offset is None:
        assert not observer["regions"] and observer["memory"][0]["address"]["unknown"]
    else:
        region, = observer["regions"]
        assert region["path"]["byte_offsets"] == [offset]
        assert region["end_exclusive"] == offset + 8 and not region["layout_proven"]


def test_observer_unsupported_phi_without_predecessor(worker):
    from tests.test_native_semantics import flow_fact
    xml = flow_xml(code=60, location=8)
    normalize(worker, [artifact("pdgx", xml)])
    assert flow_fact(worker, "nonfp.observer")["status"] == "unsupported-graph"
    assert flow_fact(worker, "nonfp.effects") is None
