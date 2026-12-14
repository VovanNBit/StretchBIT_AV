"""Независимые SSA fixtures: адресные биты не равны declared pointer types."""
import pytest

from analyzer.native_worker import NativeWorkerError
from tests.test_native_model import CONTEXT, artifact
from tests.test_native_semantics import flow_fact, worker as semantic_worker

worker = semantic_worker


def address_xml(ops, *, root="parameter", extra=(), blocks=None, entry=4096, bits=64):
    """ref1 — входной carrier, ref99 — RETURN target, остальные явно заданы."""
    location = (32 if bits == 64 else 16) if root == "stack" else (8 if bits == 64 else 4)
    root_space = "register" if root == "stack" or bits == 64 else "stack"
    values = [
        f'<addr space="{root_space}" offset="{location}" size="{bits//8}" ref="1" input="true"/>',
        f'<addr space="const" offset="0" size="{bits//8}" ref="99"/>',
    ]
    for ref, space, offset, width in extra:
        values.append(f'<addr space="{space}" offset="{offset}" size="{width}" ref="{ref}"/>')
    if blocks is None:
        body = ""
        for n, (code, out, inputs) in enumerate(ops):
            output = f'<addr ref="{out}"/>' if out is not None else '<void/>'
            operands = "".join('<spaceid name="ram"/>' if i == "ram" else
                               f'<iop value="{i[1:]}"/>' if str(i).startswith("@") else
                               f'<addr ref="{i}"/>' for i in inputs)
            body += f'<op code="{code}"><seqnum offset="{entry+n}" uniq="{n+1}"/>{output}{operands}</op>'
        body += f'<op code="10"><seqnum offset="{entry+100}" uniq="999"/><void/><addr ref="99"/></op>'
        blocks = (f'<block index="0"><rangelist><range space="ram" first="{entry}" last="{entry+100}"/>'
                  f'</rangelist>{body}</block>')
    return (f'<result><function><function name="probe"><addr space="ram" offset="{entry}"/>'
            f'<localdb><scope><symbollist><mapsym><symbol name="carrier" id="1" cat="0" index="0">'
            f'<typeref name="int{bits}_t"/></symbol><addr space="{root_space}" offset="{location}"/>'
            '</mapsym></symbollist></scope></localdb>'
            f'<ast><varnodes>{"".join(values)}</varnodes>{blocks}</ast>'
            f'<highlist><high symref="1"><typeref name="int{bits}_t"/><addr ref="1"/></high></highlist>'
            f'<prototype model="{"__fastcall" if bits == 64 else "__cdecl"}"><returnsym><void/></returnsym></prototype>'
            '</function></function></result>').encode()


def analyze(worker, xml, *, trace=False):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml)])
    result = worker.analyze_semantics(trace=trace)
    worker.request("validate")
    return result


@pytest.mark.parametrize("root", ["stack", "parameter"])
def test_cast_preserves_address_without_declared_type_equality(worker, root):
    xml = address_xml([(64, 2, [1]), (2, 3, ["ram", 2])], root=root,
                      extra=[(2, "unique", 2, 8), (3, "unique", 3, 4)])
    result = analyze(worker, xml, trace=True)
    rows = (flow_fact(worker, "semantics.stack")["memory_accesses"] if root == "stack"
            else flow_fact(worker, "semantics.memory_uses"))
    assert len(rows) == 1 and rows[0]["offset"] == 0
    assert rows[0]["type_equality_asserted"] is False
    assert any(e["reason"] == "cast-preserves-address-bits-not-types" for e in result["flow"]["trace"]["events"])
    arg = flow_fact(worker, "semantics.refined_signature")["arguments"][0]
    assert arg["value"] == "int64"  # CAST не превращает source integer в pointer declaration.


def test_cast_width_change_is_explicit_unknown(worker):
    xml = address_xml([(64, 2, [1]), (2, 3, ["ram", 2])],
                      extra=[(2, "unique", 2, 4), (3, "unique", 3, 4)])
    result = analyze(worker, xml, trace=True)
    assert flow_fact(worker, "semantics.memory_uses") == []
    assert flow_fact(worker, "semantics.address_coverage")["unresolved"] == 1
    assert any("width" in e["reason"] for e in result["flow"]["trace"]["events"])


def test_scaled_index_keeps_stack_root_and_explicit_symbolic_expression(worker):
    xml = address_xml([(65, 4, [1, 2, 3]), (64, 5, [4]), (3, None, ["ram", 5, 6])], root="stack",
                      extra=[(2, "register", 16, 8), (3, "const", 4, 8), (4, "unique", 4, 8),
                             (5, "unique", 5, 8), (6, "const", 7, 4)])
    analyze(worker, xml)
    row = flow_fact(worker, "semantics.stack")["memory_accesses"][0]
    assert row["offset"] is None and row["constant_offset"] == 0
    assert row["expression_exact"] and row["index_terms"][0]["scale_bytes"] == 4
    assert row["basis"] == "function-entry-sp"


def test_commuted_addition_and_subtraction_keep_constant_stack_offsets(worker):
    xml = address_xml([(19, 3, [2, 1]), (20, 4, [3, 2]), (2, 5, ["ram", 4])], root="stack",
                      extra=[(2, "const", 24, 8), (3, "unique", 3, 8), (4, "unique", 4, 8), (5, "unique", 5, 4)])
    analyze(worker, xml)
    assert flow_fact(worker, "semantics.stack")["memory_accesses"][0]["offset"] == 0


def test_phi_with_opaque_input_does_not_keep_first_known_root(worker):
    xml = address_xml([(9, 2, [99]), (60, 3, [1, 2]), (2, 4, ["ram", 3])], root="stack",
                      extra=[(2, "unique", 2, 8), (3, "unique", 3, 8), (4, "unique", 4, 4)])
    result = analyze(worker, xml, trace=True)
    assert flow_fact(worker, "semantics.stack")["memory_accesses"] == []
    assert flow_fact(worker, "semantics.address_coverage")["unresolved"] == 1
    assert any(e["reason"].startswith("phi-") for e in result["flow"]["trace"]["events"])


def test_phi_induction_widens_offsets_but_preserves_stack_root(worker):
    extra = [(2, "unique", 2, 8), (3, "unique", 3, 8), (4, "const", 8, 8), (5, "unique", 5, 4)]
    xml = address_xml([(60, 2, [1, 3]), (19, 3, [2, 4]), (2, 5, ["ram", 2])], root="stack", extra=extra)
    result = analyze(worker, xml, trace=True)
    row = flow_fact(worker, "semantics.stack")["memory_accesses"][0]
    assert row["offset"] is None and row["constant_offset"] is None
    assert not row["expression_exact"] and row["root_kind"] == "stack"
    assert any(e["reason"] == "phi-offset-widened-root-preserved" for e in result["flow"]["trace"]["events"])


def test_indirect_effect_is_a_barrier_not_malformed_pcode(worker):
    xml = address_xml([(1, 2, [1]), (61, 3, [2, "@1"]), (2, 4, ["ram", 3])],
                      extra=[(2, "unique", 2, 8), (3, "unique", 3, 8), (4, "unique", 4, 4)])
    result = analyze(worker, xml, trace=True)
    assert flow_fact(worker, "semantics.memory_uses") == []
    assert not any(e["reason"] == "malformed-or-unresolved-operands"
                   for e in result["flow"]["trace"]["events"])
    assert any(e["reason"] == "indirect-effect-address-barrier" for e in result["flow"]["trace"]["events"])


def test_trace_is_default_off_bounded_and_does_not_modify_model(worker):
    xml = address_xml([(64, 2, [1]), (2, 3, ["ram", 2])],
                      extra=[(2, "unique", 2, 8), (3, "unique", 3, 4)])
    result = analyze(worker, xml)
    assert "trace" not in result["flow"]
    before = worker.export()
    trace = worker.analyze_semantics(trace=True)["flow"]["trace"]
    assert len(trace["events"]) <= trace["event_limit"] and trace["dropped_attempts"] == 0
    assert worker.export() == before
    with pytest.raises(NativeWorkerError, match="trace must be boolean"):
        worker.request("analyze_semantics", revision="r0", trace="yes")
    assert worker.export() == before


def test_x86_esp_uses_32bit_register_bank_offset_not_x64_rsp_offset(worker):
    from analyzer.native_model import ImageContext
    xml = address_xml([(64, 2, [1]), (2, 3, ["ram", 2])], root="stack", bits=32,
                      extra=[(2, "unique", 2, 4), (3, "unique", 3, 4)])
    worker.begin(ImageContext("1" * 64, "x86", 32, "little"))
    worker.normalize(4096, [artifact("pdgx", xml)])
    worker.analyze_semantics()
    assert flow_fact(worker, "semantics.stack")["memory_accesses"][0]["offset"] == 0


def direct_call_xml(*, entry=4096, target=8192, root="parameter", delta=0):
    extra = [(2, "ram", target, 8), (3, "const", delta, 8), (4, "unique", 4, 8)]
    return address_xml([(19, 4, [1, 3]), (7, None, [2, 4])], entry=entry, root=root, extra=extra)


def test_callee_access_summary_substitutes_actual_stack_pointer_without_type_equality(worker):
    caller = direct_call_xml(root="stack", delta=-32)
    callee = address_xml([(66, 3, [1, 2]), (2, 4, ["ram", 3])], entry=8192,
                         extra=[(2, "const", 4, 8), (3, "unique", 3, 8), (4, "unique", 4, 4)])
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", caller)])
    worker.normalize(8192, [artifact("pdgx", callee)])
    worker.analyze_semantics(trace=True)
    fn = next(e["id"] for e in worker.export()["entities"] if e["kind"] == "function" and
              e["anchor"]["address"] == 4096)
    rows = flow_fact(worker, "semantics.stack", function=fn)["memory_accesses"]
    row = next(r for r in rows if not r["direct_observation"])
    assert row["offset"] == -28 and row["size_bytes"] == 4
    assert row["via_calls"] and row["type_equality_asserted"] is False


def test_incomplete_caller_parameter_metadata_does_not_invalidate_explicit_callee_operands(worker):
    from tests.test_native_semantics import flow_xml
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192, location=24))])
    worker.normalize(8192, [artifact("pdgx", flow_xml(entry=8192))])
    stats = worker.analyze_semantics()["flow"]
    assert stats["propagated_calls"] == 1


def test_transitive_summary_and_recursive_offsets_converge_without_unrolling_call_paths(worker):
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", direct_call_xml(delta=8))])
    recursive = address_xml([(2, 5, ["ram", 1]), (19, 4, [1, 3]), (7, None, [2, 4])], entry=8192,
                            extra=[(2, "ram", 8192, 8), (3, "const", 4, 8),
                                   (4, "unique", 4, 8), (5, "unique", 5, 4)])
    worker.normalize(8192, [artifact("pdgx", recursive)])
    stats = worker.analyze_semantics(trace=True)["flow"]
    fn = next(e["id"] for e in worker.export()["entities"] if e["kind"] == "function" and
              e["anchor"]["address"] == 4096)
    rows = flow_fact(worker, "semantics.memory_uses", function=fn)
    assert any(not r["direct_observation"] and r["offset"] is None for r in rows)
    assert stats["memory_summary_transfers"] < 100
    before = worker.export()
    worker.analyze_semantics()
    assert worker.export() == before


def test_call_summary_does_not_invent_address_for_opaque_actual(worker):
    caller = address_xml([(9, 3, [99]), (7, None, [2, 3])],
                         extra=[(2, "ram", 8192, 8), (3, "unique", 3, 8)])
    callee = address_xml([(2, 4, ["ram", 1])], entry=8192, extra=[(4, "unique", 4, 4)])
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", caller)])
    worker.normalize(8192, [artifact("pdgx", callee)])
    worker.analyze_semantics()
    fn = next(e["id"] for e in worker.export()["entities"] if e["kind"] == "function" and
              e["anchor"]["address"] == 4096)
    assert flow_fact(worker, "semantics.memory_uses", function=fn) == []


def test_different_phi_roots_are_not_silently_aliased(worker):
    xml = address_xml([(60, 3, [1, 2]), (2, 4, ["ram", 3])],
                      extra=[(2, "register", 32, 8), (3, "unique", 3, 8), (4, "unique", 4, 4)])
    xml = xml.replace(b'size="8" ref="2"/>', b'size="8" ref="2" input="true"/>')
    result = analyze(worker, xml, trace=True)
    assert flow_fact(worker, "semantics.address_coverage")["unresolved"] == 1
    assert any(e["reason"] == "phi-ambiguous-address-roots" for e in result["flow"]["trace"]["events"])


def test_displacement_overflow_does_not_invent_a_constant_offset(worker):
    xml = address_xml([(19, 3, [1, 2]), (19, 5, [3, 4]), (2, 6, ["ram", 5])],
                      extra=[(2, "const", 9223372036854775807, 8), (3, "unique", 3, 8),
                             (4, "const", 1, 8), (5, "unique", 5, 8), (6, "unique", 6, 4)])
    analyze(worker, xml)
    row = flow_fact(worker, "semantics.memory_uses")[0]
    assert row["offset"] is None and not row["expression_exact"] and row["object_bounds"] is None


def test_partial_ssa_is_not_used_for_address_provenance(worker):
    xml = address_xml([(64, 2, [1]), (2, 3, ["ram", 2])],
                      extra=[(2, "unique", 2, 8), (3, "unique", 3, 4)])
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", xml, complete=False)])
    result = worker.analyze_semantics(trace=True)
    assert flow_fact(worker, "semantics.memory_uses") == []
    assert any(e["reason"] == "partial-or-missing-pdgx-not-used" for e in result["flow"]["trace"]["events"])


def test_x64_scalar_fp_slot_is_proven_without_assigning_type_to_unbound_gpr_symbol(worker):
    from tests.test_native_semantics import flow_xml
    xml = flow_xml(location=8).replace(
        b'</varnodes>', b'<addr space="register" offset="4608" size="8" ref="4" input="true"/>'
        b'<addr space="const" offset="0" size="8" ref="99"/></varnodes>')
    xml = xml.replace(b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="4"/><addr ref="4"/></op>').replace(
        b'<void/><addr ref="1"/><addr ref="2"/>', b'<void/><addr ref="99"/><addr ref="2"/>')
    stats = analyze(worker, xml, trace=True)["flow"]
    signature = flow_fact(worker, "semantics.refined_signature")
    arg = signature["arguments"][0]
    assert arg["value"] == "float64" and arg["binding"] == "windows-x64-abi-slot"
    assert signature["argument_count"] is None
    assert stats["abi_fp_slots_recovered"] == 1
    metadata = flow_fact(worker, "semantics.signature")["ghidra"]
    assert metadata["arguments"][0]["type"] is None  # Исходный неподвязанный symbol не переписан.
    assert flow_fact(worker, "semantics.abi_slots")[0]["source_arity_proven"] is False


def test_mixed_x64_register_banks_do_not_become_a_guessed_argument_type(worker):
    from tests.test_native_semantics import flow_xml
    xml = flow_xml(location=8).replace(
        b'</varnodes>', b'<addr space="register" offset="4608" size="8" ref="4" input="true"/></varnodes>')
    xml = xml.replace(b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="4"/><addr ref="4"/></op>')
    stats = analyze(worker, xml, trace=True)["flow"]
    assert stats["abi_fp_slots_recovered"] == 0
    assert flow_fact(worker, "semantics.refined_signature")["arguments"][0]["value"] is None
    assert any(e["reason"] == "abi-slot-multiple-bank-or-width-inputs" for e in stats["trace"]["events"])


@pytest.mark.parametrize(("index", "offset", "expected"), [
    (1, 0x1240, "float64"), (2, 0x1280, "float64"), (3, 0x12c0, "float64"),
    (1, 0x1210, None),  # YMM0_H / alias внутри ZMM0, не XMM1.
])
def test_x64_fp_bank_stride_uses_zmm_alias_layout_not_xmm_width(worker, index, offset, expected):
    from tests.test_native_semantics import flow_xml
    xml = flow_xml(location=8).replace(
        b'</varnodes>', f'<addr space="register" offset="{offset}" size="8" ref="4" input="true"/>'
        '<addr space="const" offset="0" size="8" ref="99"/></varnodes>'.encode())
    xml = xml.replace(b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="4"/><addr ref="4"/></op>').replace(
        b'<void/><addr ref="1"/><addr ref="2"/>', b'<void/><addr ref="99"/><addr ref="2"/>')
    maps = b""
    registers = [8, 16, 128, 136]
    for n in range(1, index+1):
        maps += (f'<mapsym><symbol name="p{n}" id="{n+10}" cat="0" index="{n}">'
                 '<typeref name="undefined8"/></symbol>'
                 f'<addr space="register" offset="{registers[n]}"/></mapsym>').encode()
    xml = xml.replace(b"</symbollist>", maps + b"</symbollist>")
    analyze(worker, xml)
    assert flow_fact(worker, "semantics.refined_signature")["arguments"][index]["value"] == expected


def test_call_proof_without_new_type_constraint_does_not_materialize_unused_metadata_type(worker):
    from tests.test_native_semantics import flow_xml
    # Callee's symbol has no SSA value/type use. The argument list alone must
    # not turn that metadata into a recovered source type.
    callee = address_xml([], entry=8192)
    worker.begin(CONTEXT)
    worker.normalize(4096, [artifact("pdgx", flow_xml(call_target=8192, code=1))])
    worker.normalize(8192, [artifact("pdgx", callee)])
    worker.analyze_semantics()
    fn = next(e["id"] for e in worker.export()["entities"] if e["kind"] == "function" and
              e["anchor"]["address"] == 8192)
    arg = flow_fact(worker, "semantics.refined_signature", function=fn)["arguments"][0]
    assert arg["value"] is None and arg["state"] == "call-proof-without-new-type-constraint"
