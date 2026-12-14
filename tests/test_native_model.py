"""Synthetic, independently checkable import fixtures: no decompilation rewriting."""
import copy
import hashlib
import json
import xml.etree.ElementTree as ET

import pytest

from analyzer.native_model import Evidence, ImageContext, ObservationModel, canonical, unknown
from analyzer.native_normalize import Artifact, normalize_function

CONTEXT = ImageContext("1" * 64, "x86", 64, "little")
XML = b"""<result><function><function name="probe" size="4">
<addr space="ram" offset="0x1000"/>
<localdb><scope><symbollist><mapsym>
<symbol name="arg" id="0x4000" cat="0" index="0"><typeref name="int64_t" id="0x888"/></symbol>
<addr space="register" offset="0x8"/><rangelist><range space="ram" first="0xfff" last="0xfff"/></rangelist>
</mapsym></symbollist></scope></localdb>
<ast><varnodes>
<addr space="register" offset="0x8" size="8" ref="0xa" input="true"/>
<addr space="unique" offset="0x5555" size="8" ref="0xb"/>
<addr space="const" offset="0x4" size="8" ref="0xc"/>
<addr space="const" offset="0xdeadbeef0000" size="8" ref="0xd"/>
</varnodes>
<block index="0"><rangelist><range space="ram" first="0x1000" last="0x1003"/></rangelist>
<op code="19"><seqnum space="ram" offset="0x1000" uniq="0x123"/>
<addr ref="0xb"/><addr ref="0xa"/><addr ref="0xc"/></op>
<op code="10"><seqnum space="ram" offset="0x1003" uniq="0x124"/>
<void/><addr ref="0xb"/></op>
</block></ast>
<highlist>
<high symref="0x4000" repref="0xa" class="param"><typeref name="int64_t" id="0x888"/><addr ref="0xa"/></high>
<high repref="0xd" class="constant"><typeref name="undefined8" id="0x999"/><addr ref="0xd"/></high>
</highlist>
<prototype model="__fastcall"><returnsym><addr space="register" offset="0" size="4"/>
<typeref name="undefined4" id="0x999"/></returnsym></prototype>
</function></function><code/></result>"""


def artifact(channel, value, *, command=None, complete=True):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return Artifact(channel, command or channel + " @ 0x1000", raw,
                    channel + ".stdout", complete, "test-fixture")


def fixture():
    return [
        artifact("afij", [{"offset": 4096, "name": "probe", "bits": 64, "size": 4}]),
        artifact("afbj", [{"addr": 4096, "size": 4, "ninstr": 2}]),
        artifact("aoj", [
            {"addr": 4096, "size": 3, "bytes": "8b4104", "mnemonic": "mov",
             "rzil": {"opcode": "set", "dst": "rax", "src": {
                 "opcode": "loadw", "bits": 32, "mem": 0, "key": {"opcode": "var", "value": "rcx"}}},
             "esil": "4,rcx,+,[4],rax,="},
            {"addr": 4099, "size": 1, "bytes": "c3", "rzil": {"opcode": "empty"}},
        ], command="aoj 2 @ 0x1000"),
        artifact("afvlj", {"reg": [{"name": "arg", "arg": True, "type": "int64_t",
                                   "storage": {"type": "reg", "reg": "rcx"}}]}),
        artifact("afsj", {"ret": "void", "cc": "ms", "args": [{"name": "arg", "type": "int64_t", "cc": "rdi"}]}),
        artifact("afxj", [{"from": 4096, "to": 8192, "type": "CALL"}]),
        artifact("pdgj", {"code": "int probe(void) { return 7; }", "annotations": [
            {"start": 0, "end": 3, "type": "offset", "offset": 4096}]}),
        artifact("pdgx", XML),
    ]


def test_unified_model_has_separate_dialects_and_real_correlations():
    model = normalize_function(CONTEXT, 4096, fixture())
    kinds = {e.kind for e in model.entities.values()}
    assert {"function", "block", "instruction", "ir", "pcode-op", "pcode-value",
            "variable", "type", "xref", "text-span", "correlation"} <= kinds
    irs = [c.value for f in model.facts.values() if f.predicate == "representation"
           for v in f.history for c in v.claims]
    rzil = next(x for x in irs if x["dialect"] == "rzil" and isinstance(x["ast"], dict)
                and x["ast"].get("opcode") == "set")
    assert rzil["ast"]["src"]["bits"] == 32 and rzil["phase"] == "instruction-effects"
    assert any(x["ast"] == unknown("lifter unavailable; NOT a no-op") for x in irs)
    operations = [e for e in model.entities.values() if e.kind == "pcode-op"]
    assert len(operations) == 2
    assert all(e.anchor.get("dialect") != "rzil" for e in operations)
    assert any(i["code"] == "argument-location-disagreement" for i in model.issues.values())
    for fact in model.facts.values():
        for version in fact.history:
            for claim in version.claims:
                assert claim.basis and claim.evidence and claim.confidence
                assert all(e.source in model.sources for e in claim.evidence)


def renumber_xml(raw):
    root = ET.fromstring(raw)
    refs = {e.get("ref") for e in root.findall(".//ast/varnodes/addr")}
    refmap = {value: hex(0x500 + i) for i, value in enumerate(sorted(refs))}
    for e in root.iter():
        for name in ("ref", "repref", "varref"):
            if e.get(name) in refmap:
                e.set(name, refmap[e.get(name)])
        if e.tag in ("symbol", "typeref") and "id" in e.attrib:
            if e.tag == "symbol":
                e.set("id", "0x12345678")
            else:
                e.set("id", "0xbadbad")
        if "symref" in e.attrib:
            e.set("symref", "0x12345678")
        if e.tag == "seqnum":
            e.set("uniq", hex(int(e.get("uniq"), 0) + 10))
        if e.tag == "addr" and e.get("space") == "unique":
            e.set("offset", "0xabcdef012345")
        if e.tag == "addr" and e.get("offset") == "0xdeadbeef0000":
            e.set("offset", "0xbeefdead1111")
        if e.tag == "block" and "index" in e.attrib:
            e.set("index", "50")
    varnodes = root.find(".//ast/varnodes")
    varnodes[:] = list(reversed(list(varnodes)))
    return ET.tostring(root)


def test_ids_and_semantic_digest_ignore_engine_handles_and_orphan_space_pointers():
    before = fixture()
    after = before[:-1] + [artifact("pdgx", renumber_xml(XML))]
    left = normalize_function(CONTEXT, 4096, before)
    right = normalize_function(CONTEXT, 4096, list(reversed(after)))
    assert set(left.entities) == set(right.entities)
    assert left.semantic_digest() == right.semantic_digest()
    assert left.to_dict()["sources"] != right.to_dict()["sources"]  # raw provenance is NOT falsified
    text = canonical(right.semantic_dict())
    assert "beefdead" not in text and "abcdef012345" not in text
    repeated = normalize_function(CONTEXT, 4096, before)
    assert canonical(left.to_dict()) == canonical(repeated.to_dict())


def test_real_constant_is_not_masked_like_an_opaque_handle():
    other = XML.replace(b'offset="0x4"', b'offset="0x5"')
    left = normalize_function(CONTEXT, 4096, fixture())
    right = normalize_function(CONTEXT, 4096, fixture()[:-1] + [artifact("pdgx", other)])
    assert left.semantic_digest() != right.semantic_digest()


def test_history_preserves_evidence_and_does_not_invent_retractions():
    model = normalize_function(CONTEXT, 4096, fixture())
    old_digest = model.semantic_digest()
    restored = ObservationModel.from_dict(json.loads(canonical(model.to_dict())))
    assert canonical(model.to_dict()) == canonical(restored.to_dict())
    normalize_function(CONTEXT, 4096, fixture()[:-1] + [artifact("pdgx", renumber_xml(XML))],
                       model=restored, revision="r1")
    assert restored.semantic_digest("r1") == old_digest
    assert all(v.change == "unchanged" for f in restored.facts.values() for v in f.history if v.revision == "r1")
    changed = fixture()
    changed[0] = artifact("afij", [{"offset": 4096, "name": "renamed", "bits": 64, "size": 4}])
    normalize_function(CONTEXT, 4096, changed, model=restored, revision="r2")
    names = [f for f in restored.facts.values() if f.predicate == "name" and f.channel == "afij"]
    assert names[0].history[-1].change == "changed"
    assert names[0].history[0].claims[0].value == "probe"
    fn = next(e.id for e in restored.entities.values() if e.kind == "function")
    assert restored.claims(fn, "name", "never-observed") == []


@pytest.mark.parametrize("channel,value,complete", [
    ("aoj", b'{"missing":true}', True), ("aoj", [None], True),
    ("afbj", [{"size": 4}], True), ("pdgx", b"<broken", True),
    ("pdgx", b'<!DOCTYPE x [<!ENTITY x "x">]><result/>', True),
    ("pdgx", b"<partial", False),
])
def test_incomplete_and_malformed_data_become_explicit_unknowns(channel, value, complete):
    model = normalize_function(CONTEXT, 4096, [artifact(channel, value, complete=complete)])
    assert any(i["kind"] == "incomplete" for i in model.issues.values())
    assert not any(e.kind == "instruction" for e in model.entities.values())


def test_conflicting_boundaries_are_detected_but_not_repaired():
    data = fixture()
    data[1] = artifact("afbj", [{"addr": 4096, "size": 2, "ninstr": 2, "jump": 4097}])
    data.append(artifact("aoj", [{"addr": 4096, "size": 2, "bytes": "90"}],
                         command="aoj 1 @ 0x1000"))
    model = normalize_function(CONTEXT, 4096, data)
    codes = {i["code"] for i in model.issues.values()}
    assert "inconsistent-source-claims" in codes
    assert "instruction-length-disagreement" not in codes  # conflicting size -> no selected winner
    instruction = next(e.id for e in model.entities.values() if e.kind == "instruction" and e.anchor["address"] == 4096)
    sizes = {c.value for _, c in model.claims(instruction, "size")}
    assert sizes == {2, 3}


def test_known_bad_edge_and_size_are_contradictions():
    data = fixture()
    data[1] = artifact("afbj", [{"addr": 4096, "size": 2, "ninstr": 2, "jump": 4097}])
    model = normalize_function(CONTEXT, 4096, data)
    codes = {i["code"] for i in model.issues.values()}
    assert {"edge-into-instruction", "instruction-crosses-block-end"} <= codes


def test_incoming_pcode_edges_and_slot_numbers_are_not_reversed():
    root = ET.fromstring(XML)
    ast = root.find(".//ast")
    block = ET.SubElement(ast, "block", index="8")
    r = ET.SubElement(block, "rangelist")
    ET.SubElement(r, "range", space="ram", first="0x1010", last="0x1010")
    incoming = ET.SubElement(ast, "blockedge", index="8")
    ET.SubElement(incoming, "edge", end="0", rev="7")
    data = fixture()[:-1] + [artifact("pdgx", ET.tostring(root))]
    model = normalize_function(CONTEXT, 4096, data)
    edges = [c.value for f in model.facts.values() if f.predicate == "relation" and f.channel == "pdgx"
             for v in f.history for c in v.claims]
    edge = next(x for x in edges if "outgoing_slot" in x)
    assert edge["outgoing_slot"] == 7
    assert model.entities[edge["source"]].anchor["ranges"][0]["first"] == 4096
    assert model.entities[edge["target"]].anchor["ranges"][0]["first"] == 4112


def test_actual_byte_sizes_and_type_alignment_are_not_guessed():
    model = normalize_function(CONTEXT, 4096, fixture())
    types = [c.value for f in model.facts.values() if f.predicate == "description"
             for v in f.history for c in v.claims]
    assert all(t["alignment_bytes"] is None for t in types)
    assert any(t["format"] == "c-spelling" and t["size_bytes"] is None for t in types)


def test_each_revision_keeps_conflicting_claims_and_rejects_missing_basis():
    m = ObservationModel(CONTEXT)
    subject = m.entity("function", "image", {"address": 4096})
    src = m.source("test", hashlib.sha256(b"test").hexdigest(), locator="", command="", producer="test")
    evidence = Evidence(src, "/size")
    with pytest.raises(ValueError):
        m.observe(subject, "size", 3, evidence)
    m.observe(subject, "size", 3, evidence, basis=("test",))
    m.observe(subject, "size", 4, evidence, basis=("test",))
    m.detect_claim_conflicts()
    assert len(m.claims(subject, "size")) == 2
    assert any(x["code"] == "inconsistent-source-claims" for x in m.issues.values())


def test_different_binary_contexts_are_not_merged():
    model = normalize_function(CONTEXT, 4096, fixture())
    context = copy.copy(CONTEXT)
    with pytest.raises(ValueError):
        normalize_function(ImageContext("2"*64, context.architecture, context.bits), 4096, [], model=model)


def test_history_cannot_be_retroactively_changed():
    model = normalize_function(CONTEXT, 4096, fixture())
    normalize_function(CONTEXT, 4096, fixture(), model=model, revision="r1")
    with pytest.raises(ValueError, match="immutable"):
        normalize_function(CONTEXT, 4096, fixture(), model=model, revision="r0")


def test_missing_evidence_in_serialized_model_is_rejected():
    data = normalize_function(CONTEXT, 4096, fixture()).to_dict()
    data["facts"][0]["history"][0]["claims"][0]["evidence"][0]["source"] = "missing"
    with pytest.raises(ValueError, match="evidence"):
        ObservationModel.from_dict(data)


def test_unicode_annotation_offsets_are_utf8_bytes():
    item = artifact("pdgj", {"code": "яx", "annotations": [
        {"start": 2, "end": 3, "type": "offset", "offset": 4096},
        {"start": 1, "end": 2, "type": "offset", "offset": 4096},
    ]})
    model = normalize_function(CONTEXT, 4096, [item])
    spans = [e for e in model.entities.values() if e.kind == "text-span"]
    assert len(spans) == 1 and spans[0].anchor["start_byte"] == 2
    assert any(i["code"] == "annotation-range-invalid" for i in model.issues.values())


def test_missing_later_ir_is_unknown_not_silently_carried_forward():
    model = normalize_function(CONTEXT, 4096, fixture())
    normalize_function(CONTEXT, 4096, [fixture()[0]], model=model, revision="r1")
    assert not any(e["kind"] == "instruction" for e in model.semantic_dict("r1")["entities"])
    assert any(e.kind == "instruction" for e in model.entities.values())  # retained only in history


def test_symbol_usepoint_is_not_an_instruction_or_a_proven_live_range():
    model = normalize_function(CONTEXT, 4096, fixture())
    symbol = next(e for e in model.entities.values()
                  if e.kind == "variable" and e.anchor["dialect"] == "ghidra-optimized-ssa")
    assert symbol.anchor["use_ranges"][0]["role"] == "symbol-usepoint-range"
    assert symbol.anchor["use_ranges"][0]["first"] == 4095  # legitimate entry-minus-one sentinel


def test_block_index_renumbering_and_block_order_do_not_change_edges():
    root = ET.fromstring(XML)
    ast = root.find(".//ast")
    block = ET.SubElement(ast, "block", index="8")
    r = ET.SubElement(block, "rangelist")
    ET.SubElement(r, "range", space="ram", first="0x1010", last="0x1010")
    incoming = ET.SubElement(ast, "blockedge", index="8")
    ET.SubElement(incoming, "edge", end="0", rev="7")
    left = normalize_function(CONTEXT, 4096, fixture()[:-1] + [artifact("pdgx", ET.tostring(root))])
    for element in root.iter():
        if element.tag in ("block", "blockedge"):
            element.set("index", str(int(element.get("index")) + 50))
        if element.tag == "edge":
            element.set("end", str(int(element.get("end")) + 50))
    ast[:] = list(reversed(list(ast)))
    right = normalize_function(CONTEXT, 4096, fixture()[:-1] + [artifact("pdgx", ET.tostring(root))])
    assert left.semantic_digest() == right.semantic_digest()
