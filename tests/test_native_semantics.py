"""Начало этапа5: engine type evidence, не переписывание C или Python-эталона."""
import json
import os
from pathlib import Path

import pytest

from analyzer.native_model import ObservationModel
from analyzer.native_worker import NativeWorker, NativeWorkerError
from tests.test_native_model import CONTEXT, XML, artifact


@pytest.fixture
def worker():
    path = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER",
                              "build/analysis-worker-semantic-final/analysis-worker.exe"))
    if os.name != "nt" or not path.is_file():
        pytest.skip("Build semantic worker")
    with NativeWorker(path) as w:
        if "semantic_analysis" not in w.hello:
            pytest.skip("Worker has no semantic pass")
        yield w


def inputs(ret="int32_t", xml=None, complete=True):
    return [artifact("afsj", {"ret": ret, "args": [{"name": "a", "type": "int64_t"}]}),
            artifact("pdgx", xml or XML.replace(b'undefined4', b'int32_t'), complete=complete)]


def signature(model):
    fact = next(f for f in model["facts"] if f["predicate"] == "semantics.signature")
    return fact["history"][-1]["claims"][0]["value"]


def test_engine_types_are_additive_and_have_provenance(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs())
    base = worker.export()
    result = worker.analyze_semantics()
    model = worker.export()
    worker.request("validate")
    restored = ObservationModel.from_dict(model)
    restored.validate()
    assert worker.semantic() == restored.semantic_dict()
    for key in ("facts", "entities", "sources", "issues"):
        expected = {r["id"]: r for r in base[key]}
        assert {r["id"]: r for r in model[key] if r["id"] in expected} == expected
    value = signature(model)
    assert value["consensus"]["return_type"] == {"value": "int32", "state": "supported"}
    assert value["consensus"]["arguments"][0]["value"] == "int64"
    assert value["ghidra"]["argument_count"] == 1
    assert not result["applied_to_decompiler"] and not value["applied_to_decompiler"]
    for fact in model["facts"]:
        if fact["channel"] == "semantic-analysis":
            claim = fact["history"][0]["claims"][0]
            assert claim["basis"] and claim["evidence"]
    before = json.dumps(model, sort_keys=True)
    worker.analyze_semantics()
    assert json.dumps(worker.export(), sort_keys=True) == before


def test_conflicting_return_is_not_silently_overridden(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs(ret="void"))
    assert worker.analyze_semantics()["signature_conflicts"] == 1
    value = signature(worker.export())
    assert value["rizin"]["return_type"] == "void"
    assert value["ghidra"]["return_type"] == "int32"
    assert value["consensus"]["return_type"] == {"value": None, "state": "conflict"}


def test_undefined_type_and_partial_input_stay_unknown(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs(ret="undefined8", xml=XML, complete=False))
    worker.analyze_semantics()
    value = signature(worker.export())
    assert not value["ghidra"]["available"]
    assert value["consensus"]["return_type"]["state"] == "unknown"
    assert value["ghidra"]["argument_count"] is None


def test_parameter_gap_does_not_invent_alignment(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs(xml=XML.replace(b'index="0"', b'index="2"')))
    worker.analyze_semantics()
    value = signature(worker.export())
    assert value["ghidra"]["argument_count"] is None
    assert all(a["value"] is None for a in value["consensus"]["arguments"])


def test_oversized_parameter_metadata_is_unknown_not_wrapped(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs(xml=XML.replace(b'index="0"', b'index="184467440737095516160"')))
    worker.analyze_semantics()
    value = signature(worker.export())
    assert value["ghidra"]["argument_count"] is None


def test_stack_entry_basis_is_not_rebased_or_given_lifetime(worker):
    local = b"""<mapsym><symbol name="local" cat="-1"><typeref name="int32_t"/></symbol>
    <addr space="stack" offset="0xfffffffffffffff0"/></mapsym>"""
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs(xml=XML.replace(b"</symbollist>", local + b"</symbollist>")))
    result = worker.analyze_semantics()
    fact = next(f for f in worker.export()["facts"] if f["predicate"] == "semantics.variables")
    stack = next(v for v in fact["history"][0]["claims"][0]["value"] if v["stack"])
    assert result["stack_observations"] == 1
    assert stack["storage"]["offset"] == -16
    assert stack["storage"]["basis"] == "function-entry-sp"
    assert stack["lifetime"] is None and stack["type"] == "int32"


def test_semantic_history_and_failed_old_revision_are_transactional(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, inputs())
    worker.analyze_semantics()
    before = worker.semantic()
    worker.normalize(4096, inputs(ret="double"), revision="r1")
    worker.analyze_semantics(revision="r1")
    after = worker.export()
    assert worker.semantic("r0") == before
    with pytest.raises(NativeWorkerError, match="immutable"):
        worker.analyze_semantics(revision="r0")
    assert worker.export() == after


def flow_xml(*, entry=4096, code=47, parameter_type="undefined8", return_type="undefined8",
             location=4608, width=8, extra_blocks="", edges="", call_target=None):
    """Маленький SSA fixture: заданные операции/ABI, без source oracle в worker."""
    target = (f'<addr space="ram" offset="{call_target}" size="8" ref="3"/>'
              if call_target else "")
    operation = (f'<op code="7"><seqnum offset="{entry}" uniq="1"/><addr ref="2"/>'
                 '<addr ref="3"/><addr ref="1"/></op>' if call_target else
                 f'<op code="{code}"><seqnum offset="{entry}" uniq="1"/><addr ref="2"/>'
                 '<addr ref="1"/>' + ('<addr ref="1"/>' if code == 47 else "") + '</op>')
    return f"""<result><function><function name="probe"><addr space="ram" offset="{entry}"/>
    <localdb><scope><symbollist><mapsym>
    <symbol name="arg" id="1" cat="0" index="0"><typeref name="{parameter_type}"/></symbol>
    <addr space="register" offset="{location}"/></mapsym></symbollist></scope></localdb>
    <ast><varnodes>
    <addr space="register" offset="{location}" size="{width}" ref="1" input="true"/>
    <addr space="unique" offset="99" size="{width}" ref="2"/>{target}
    </varnodes><block index="0"><rangelist><range space="ram" first="{entry}" last="{entry+3}"/></rangelist>
    {operation}<op code="10"><seqnum offset="{entry+3}" uniq="2"/>
    <void/><addr ref="1"/><addr ref="2"/></op></block>{extra_blocks}{edges}</ast>
    <highlist><high symref="1"><typeref name="{parameter_type}"/><addr ref="1"/></high></highlist>
    <prototype model="__fastcall"><returnsym><addr space="register" offset="4608" size="{width}"/>
    <typeref name="{return_type}"/></returnsym></prototype>
    </function></function></result>""".encode()


def flow_fact(worker, predicate, *, function=None):
    return next(f["history"][-1]["claims"][0]["value"] for f in worker.export()["facts"]
                if f["predicate"] == predicate and (function is None or f["subject"] == function))


def test_ssa_float_constraints_override_integer_metadata_with_proof(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("afsj", {"ret": "int32_t", "args": [{"type": "int32_t"}]}),
                            artifact("pdgx", flow_xml())])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")
    assert value["return_type"]["value"] == "float64"
    assert value["arguments"][0]["value"] == "float64"
    assert value["arguments"][0]["proof"]
    assert value["abi_validated"] and value["argument_count"] == 1
    assert "int32" in value["return_type"]["rejected_candidates"]
    assert flow_fact(worker, "semantics.cfg")["entry_unique"]
    worker.request("validate")


@pytest.mark.parametrize(("code", "expected"), [(56, None), (57, "float64"), (58, "float64")])
def test_ghidra_float_conversion_opcodes_are_not_confused(worker, code, expected):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(code=code))])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["value"] == expected


def test_width_constraints_resolve_candidate_without_engine_vote(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("afsj", {"ret": "int32_t", "args": []}),
                            artifact("pdgx", flow_xml(code=1, width=4, location=8,
                                                      parameter_type="int32_t", return_type="int64_t"))])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")["return_type"]
    assert value["value"] == "int32"
    assert value["rejected_candidates"] == ["int64"]


def test_integer_signedness_without_proof_stays_ambiguous(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("afsj", {"ret": "uint32_t", "args": []}),
                            artifact("pdgx", flow_xml(code=1, width=4, location=8, return_type="int32_t"))])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")["return_type"]
    assert value["value"] is None and value["state"] == "ambiguous"


def test_partial_ssa_is_not_used_for_constraint_inference(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(), complete=False)])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")
    assert value["return_type"]["value"] is None
    assert value["argument_count"] is None


def test_cfg_reachability_and_live_values_use_imported_edges(worker):
    block = ('<block index="1"><rangelist><range space="ram" first="4100" last="4101"/></rangelist>'
             '<op code="10"><seqnum offset="4100" uniq="3"/><void/><addr ref="1"/><addr ref="2"/></op></block>')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(
        extra_blocks=block, edges='<blockedge index="1"><edge end="0" rev="0"/></blockedge>'))])
    worker.analyze_semantics()
    rows = flow_fact(worker, "semantics.cfg")["blocks"]
    assert len(rows) == 2 and all(r["reachable"] for r in rows)
    assert any(r["live_out"] for r in rows)
    assert any(r["live_in"] for r in rows)


def test_direct_call_propagates_constraints_bidirectionally_not_metadata_votes(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192))])
    worker.normalize(8192, [artifact("pdgx", flow_xml(entry=8192))])
    result = worker.analyze_semantics()
    functions = [e for e in worker.export()["entities"] if e["kind"] == "function"]
    caller = next(e["id"] for e in functions if e["anchor"]["address"] == 4096)
    signature = flow_fact(worker, "semantics.refined_signature", function=caller)
    assert signature["return_type"]["value"] == "float64"
    assert signature["arguments"][0]["value"] == "float64"
    assert result["flow"]["propagated_calls"] == 1


def test_unresolved_call_does_not_invent_external_prototype(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192))])
    result = worker.analyze_semantics()
    assert result["flow"]["propagated_calls"] == 0
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["value"] is None


def test_abi_mismatch_blocks_interprocedural_alignment(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192))])
    worker.normalize(8192, [artifact("pdgx", flow_xml(entry=8192, location=24))])
    result = worker.analyze_semantics()
    assert result["flow"]["propagated_calls"] == 0
    calls = [f for f in worker.export()["facts"] if f["predicate"] == "semantics.calls"]
    assert any(not f["history"][-1]["claims"][0]["value"][0]["propagation"]
               for f in calls if f["history"][-1]["claims"][0]["value"])


def test_stack_affine_offset_and_memory_access_keep_entry_basis(worker):
    xml = flow_xml(code=1, location=32).replace(
        b'</varnodes>', b'<addr space="const" offset="18446744073709551600" size="8" ref="4"/>'
        b'<addr space="unique" offset="100" size="8" ref="5"/></varnodes>')
    xml = xml.replace(b'<op code="10">',
        b'<op code="66"><seqnum offset="4097" uniq="4"/><addr ref="5"/><addr ref="1"/><addr ref="4"/></op>'
        b'<op code="3"><seqnum offset="4098" uniq="5"/><void/><spaceid name="ram"/>'
        b'<addr ref="5"/><addr ref="2"/></op><op code="10">')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    stack = flow_fact(worker, "semantics.stack")
    assert stack["memory_accesses"][0]["offset"] == -16
    assert stack["memory_accesses"][0]["access"] == "write"
    assert stack["memory_accesses"][0]["basis"] == "function-entry-sp"
    assert stack["lifetimes"] is None and stack["rizin_frame_rebasing"] is None


def test_recursive_call_constraints_converge_and_remain_idempotent(worker):
    xml = flow_xml(call_target=4096).replace(
        b'<op code="10">', b'<op code="47"><seqnum offset="4097" uniq="3"/>'
        b'<addr ref="2"/><addr ref="1"/><addr ref="1"/></op><op code="10">')
    # Keep one SSA definition of the return: call is side-effect-only.
    xml = xml.replace(b'<seqnum offset="4096" uniq="1"/><addr ref="2"/>',
                      b'<seqnum offset="4096" uniq="1"/><void/>')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    result = worker.analyze_semantics()
    assert result["flow"]["propagated_calls"] == 1
    before = worker.export()
    worker.analyze_semantics()
    assert worker.export() == before


def test_phi_incompatible_machine_uses_preserve_conflict(worker):
    xml = flow_xml().replace(
        b'</varnodes>', b'<addr space="unique" offset="100" size="8" ref="4"/>'
        b'<addr space="unique" offset="101" size="8" ref="5"/></varnodes>')
    xml = xml.replace(b'<op code="10">',
        b'<op code="60"><seqnum offset="4097" uniq="3"/><addr ref="4"/>'
        b'<addr ref="1"/><addr ref="2"/></op>'
        b'<op code="17"><seqnum offset="4098" uniq="4"/><addr ref="5"/><addr ref="4"/></op><op code="10">')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["state"] == "conflict"


@pytest.mark.parametrize("code", [47, 33])
def test_unresolved_operand_has_explicit_limitation_not_a_type_proof(worker, code):
    worker.begin(CONTEXT)
    xml = flow_xml().replace(b'code="47"', f'code="{code}"'.encode()).replace(
        b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="999"/></op>')
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["value"] is None
    assert flow_fact(worker, "semantics.flow_limitations")


def test_overlapping_stack_regions_are_observations_not_merged_locals(worker):
    maps = b"""<mapsym><symbol name="a" cat="-1"><typeref name="int32_t"/></symbol>
    <addr space="stack" offset="18446744073709551600" size="4"/></mapsym>
    <mapsym><symbol name="b" cat="-1"><typeref name="int32_t"/></symbol>
    <addr space="stack" offset="18446744073709551602" size="4"/></mapsym>"""
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml().replace(b"</symbollist>", maps + b"</symbollist>"))])
    worker.analyze_semantics()
    stack = flow_fact(worker, "semantics.stack")
    assert len(stack["slots"]) == 2
    assert len(stack["overlapping_regions"]) == 1
    assert all(s["lifetime"] is None for s in stack["slots"])


def test_indirect_calls_do_not_reuse_direct_target_address(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192).replace(b'code="7"', b'code="8"'))])
    worker.normalize(8192, [artifact("pdgx", flow_xml(entry=8192))])
    result = worker.analyze_semantics()
    assert result["flow"]["propagated_calls"] == 0


def test_two_ssa_definitions_fail_closed_instead_of_last_definition_wins(worker):
    xml = flow_xml().replace(
        b'<op code="10">', b'<op code="1"><seqnum offset="4097" uniq="3"/>'
        b'<addr ref="2"/><addr ref="1"/></op><op code="10">')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["state"] == "conflict"


def test_unreachable_block_is_not_signature_evidence(worker):
    dead = ('<block index="1"><rangelist><range space="ram" first="4100" last="4101"/></rangelist>'
            '<op code="47"><seqnum offset="4100" uniq="3"/><addr ref="4"/>'
            '<addr ref="1"/><addr ref="1"/></op>'
            '<op code="10"><seqnum offset="4101" uniq="4"/><void/><addr ref="1"/><addr ref="4"/></op></block>')
    xml = flow_xml(code=1, width=4, location=8, parameter_type="int32_t",
                   return_type="int32_t", extra_blocks=dead).replace(
                       b'</varnodes>', b'<addr space="unique" offset="100" size="4" ref="4"/></varnodes>')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["return_type"]["value"] == "int32"
    assert sorted(row["reachable"] for row in flow_fact(worker, "semantics.cfg")["blocks"]) == [False, True]


def test_revision_cfg_does_not_reuse_historical_blocks(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml())])
    worker.analyze_semantics()
    before = worker.semantic("r0")
    worker.normalize(4096, [artifact("pdgx", flow_xml(code=1))], revision="r1")
    worker.analyze_semantics(revision="r1")
    assert len(flow_fact(worker, "semantics.cfg")["blocks"]) == 1
    assert worker.semantic("r0") == before


def test_wide_integer_abi_carrier_does_not_prove_int64_declaration(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("afsj", {"ret": "int32_t", "args": []}),
                            artifact("pdgx", flow_xml(code=1, return_type="int64_t"))])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")["return_type"]
    assert value["value"] is None
    assert value["accepted_candidates"] == ["int32", "int64"]


def test_x86_cdecl_stack_parameter_locations_are_validated(worker):
    from analyzer.native_model import ImageContext
    worker.begin(ImageContext("1" * 64, "x86", 32, "little"))
    xml = flow_xml(code=1, width=4, location=8).replace(
        b'space="register" offset="8"', b'space="stack" offset="4"').replace(b'__fastcall', b'__cdecl')
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["abi_validated"]


def test_x64_float_parameter_cannot_be_validated_in_gpr_bank(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(parameter_type="double", location=8))])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")
    assert not value["abi_validated"] and value["argument_count"] is None


def test_unbound_xmm_input_is_diagnosed_without_remapping_parameter(worker):
    xml = flow_xml(location=8).replace(
        b'</varnodes>', b'<addr space="register" offset="4608" size="8" ref="4" input="true"/></varnodes>')
    xml = xml.replace(b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="4"/><addr ref="4"/></op>')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.refined_signature")["argument_count"] is None
    assert any(v["reason"] == "x64-unbound-xmm-input-versus-parameter-bank"
               for v in flow_fact(worker, "semantics.flow_limitations"))
    assert flow_fact(worker, "semantics.refined_signature")["arguments"][0]["value"] is None


def test_x86_double_parameters_advance_stack_by_size_not_parameter_index(worker):
    from analyzer.native_model import ImageContext
    xml = flow_xml(parameter_type="double", location=8).replace(
        b'space="register" offset="8"', b'space="stack" offset="4"').replace(b'__fastcall', b'__cdecl')
    maps = b"""<mapsym><symbol name="b" id="4" cat="0" index="1"><typeref name="double"/></symbol>
    <addr space="stack" offset="12"/></mapsym>
    <mapsym><symbol name="c" id="5" cat="0" index="2"><typeref name="int32_t"/></symbol>
    <addr space="stack" offset="20"/></mapsym>"""
    worker.begin(ImageContext("1" * 64, "x86", 32, "little"))
    worker.normalize(4096, [artifact("pdgx", xml.replace(b"</symbollist>", maps + b"</symbollist>"))])
    worker.analyze_semantics()
    value = flow_fact(worker, "semantics.refined_signature")
    assert value["abi_validated"] and value["argument_count"] == 3


def test_low_part_use_does_not_invent_narrow_source_declaration(worker):
    xml = flow_xml(code=1, parameter_type="int64_t", location=8).replace(
        b'</varnodes>', b'<addr space="const" offset="0" size="4" ref="4"/>'
        b'<addr space="unique" offset="100" size="4" ref="5"/></varnodes>')
    xml = xml.replace(b'<op code="10">',
        b'<op code="63"><seqnum offset="4097" uniq="3"/><addr ref="5"/>'
        b'<addr ref="1"/><addr ref="4"/></op><op code="10">')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    arg = flow_fact(worker, "semantics.refined_signature")["arguments"][0]
    assert arg["value"] is None and arg["state"] == "source-width-underdetermined"
    assert arg["low_part_use_bytes"] == [4] and arg["declared_source_width"] is None


@pytest.mark.parametrize("kind", ["struct", "callback", "incomplete_callback"])
def test_struct_and_callback_representation_requires_explicit_engine_description(worker, kind):
    scalar = '<typeref name="int32_t"/>'
    prototype = (f'<prototype model="__cdecl" dotdotdot="false"><returnsym>{scalar}</returnsym>'
                 f'<internallist><param>{scalar}</param><param>{scalar}</param></internallist></prototype>')
    if kind == "incomplete_callback":
        prototype = prototype.replace(' dotdotdot="false"', '')
    inner = ('<type metatype="struct" name="Packet" size="12"><field name="count" offset="4">'
             f'{scalar}</field></type>' if kind == "struct" else
             f'<type metatype="code" size="1">{prototype}</type>')
    declared = f'<type metatype="ptr" size="8">{inner}</type>'.encode()
    xml = flow_xml(code=1, location=8).replace(b'<typeref name="undefined8"/>', declared)
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    data = flow_fact(worker, "semantics.refined_signature")["ghidra_extended"]
    expected = {"struct": "struct Packet*", "callback": "fnptr(int32,int32)->int32", "incomplete_callback": None}
    assert data["arguments"][0]["type"] == expected[kind]
    worker.request("validate")


def test_memory_field_access_is_useful_without_guessing_a_struct_layout(worker):
    xml = flow_xml(code=1, location=8, parameter_type="int64_t").replace(
        b'</varnodes>', b'<addr space="const" offset="4" size="8" ref="4"/>'
        b'<addr space="unique" offset="100" size="8" ref="5"/></varnodes>')
    xml = xml.replace(b'<op code="1"><seqnum offset="4096" uniq="1"/><addr ref="2"/><addr ref="1"/></op>',
        b'<op code="66"><seqnum offset="4096" uniq="1"/><addr ref="5"/><addr ref="1"/><addr ref="4"/></op>'
        b'<op code="2"><seqnum offset="4097" uniq="3"/><addr ref="2"/><spaceid name="ram"/><addr ref="5"/></op>')
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    use = flow_fact(worker, "semantics.memory_uses")[0]
    assert use["offset"] == 4 and use["access"] == "read"
    assert use["pointee_type"] is None and use["struct_layout"] is None


def test_interprocedural_utility_measures_new_information_not_just_link_count(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192))])
    worker.normalize(8192, [artifact("pdgx", flow_xml(entry=8192))])
    stats = worker.analyze_semantics()["flow"]
    assert stats["interprocedural_gained_types"] >= 1
    assert stats["interprocedural_changed_slots"] >= stats["interprocedural_gained_types"]
