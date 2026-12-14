"""Строгий bounded bit-vector DAG contract между SSA-ревизиями."""
import json

import pytest

from tests.test_native_integration import engine_context, snapshots, worker as integration_worker
from tests.test_native_model import CONTEXT, artifact

worker = integration_worker


def memory_snapshots(*, bound=False, sign=18, scale=8, register=128, site=4098,
                     copy_count=0, unsupported=False, commute=False, pointer_register=16,
                     wide_input=False, cycle=False):
    rows = snapshots(bound=bound)
    xml = next(a.raw for a in rows if a.channel == "pdgx")
    maps = b"""<mapsym><symbol name="pointer" id="2" cat="0" index="1"><typeref name="int64_t"/></symbol>
    <addr space="register" offset="16"/></mapsym>
    <mapsym><symbol name="index" id="3" cat="0" index="2"><typeref name="int64_t"/></symbol>
    <addr space="register" offset="128"/></mapsym>"""
    maps = maps.replace(b'offset="16"', f'offset="{pointer_register}"'.encode())
    values = (f'<addr space="register" offset="{pointer_register}" size="8" ref="20" input="true"/>'
              f'<addr space="register" offset="{register}" size="{4 if bound and not wide_input else 8}"'
              ' ref="21" input="true"/>'
              '<addr space="const" offset="0" size="4" ref="22"/>'
              '<addr space="unique" offset="23" size="4" ref="23"/>'
              '<addr space="unique" offset="24" size="8" ref="24"/>'
              f'<addr space="const" offset="{scale}" size="8" ref="25"/>'
              '<addr space="unique" offset="26" size="8" ref="26"/>'
              '<addr space="unique" offset="27" size="8" ref="27"/>').encode()
    operations = ""

    def op(code, out, inputs, number):
        output = '<void/>' if out is None else f'<addr ref="{out}"/>'
        ins = "".join('<spaceid name="ram"/>' if n == "ram" else f'<addr ref="{n}"/>' for n in inputs)
        return (f'<op code="{code}"><seqnum offset="{site}" uniq="{number}"/>{output}{ins}</op>')

    if not bound:
        operations += op(63, 23, [21, 22], 20)
    narrowed = 21 if bound else 23
    for n in range(copy_count):
        ref = 100 + n
        values += f'<addr space="unique" offset="{ref}" size="4" ref="{ref}"/>'.encode()
        operations += op(64 if n % 2 else 1, ref, [narrowed], 100 + n)
        narrowed = ref
    if unsupported:
        operations += op(2, 24, ["ram", 20], 21)
    else:
        operations += op(sign, 24, [26 if cycle else narrowed], 21)
    operations += op(32, 26, [25, 24] if commute else [24, 25], 22)
    operations += op(19, 27, [20, 26], 23)
    operations += op(3, None, ["ram", 27, 2], 24)
    xml = xml.replace(b"</symbollist>", maps + b"</symbollist>").replace(b"</varnodes>", values + b"</varnodes>")
    xml = xml.replace(b"</highlist>", b'<high symref="2"><typeref name="int64_t"/><addr ref="20"/></high>'
                                    b'<high symref="3"><typeref name="int64_t"/><addr ref="21"/></high></highlist>')
    xml = xml.replace(b"</block>", operations.encode() + b"</block>")
    variables = json.loads(next(a.raw for a in rows if a.channel == "afvlj"))
    if not bound:
        variables["reg"] += [{"name": "arg2", "arg": True, "type": "int64_t",
                              "storage": {"type": "reg", "reg": "rdx"}},
                             {"name": "arg3", "arg": True, "type": "int64_t",
                              "storage": {"type": "reg", "reg": "r8"}}]
    return [a for a in rows if a.channel not in {"pdgx", "afvlj"}] + [
        artifact("pdgx", xml), artifact("afvlj", variables)]


def prepare(worker, **options):
    rows = memory_snapshots(**options)
    worker.normalize(4096, rows)
    worker.analyze_semantics()
    return worker.plan_refinement(4096, engine_context(rows))


@pytest.mark.parametrize("copies", [0, 3])
def test_identical_bit_expressions_survive_rebinding_ids_casts_and_low_register_slice(worker, copies):
    plan = prepare(worker)
    assert plan["status"] == "candidate", plan
    worker.normalize(4096, memory_snapshots(bound=True, copy_count=copies), revision="r1")
    worker.analyze_semantics(revision="r1")
    result = worker.verify_refinement(plan)
    assert result["accepted"], result
    encoded = json.dumps(plan["memory_contract_before"])
    assert "pcode-value:" not in encoded and "variable:" not in encoded
    worker.request("validate")


@pytest.mark.parametrize("options", [{"sign": 17}, {"scale": 4}, {"register": 136}, {"site": 4097},
                                    {"unsupported": True}, {"commute": True}, {"pointer_register": 136},
                                    {"wide_input": True}, {"cycle": True}, {"sign": 60}])
def test_signedness_scale_entry_register_access_site_and_unknown_expressions_are_not_ignored(worker, options):
    plan = prepare(worker)
    assert plan["status"] == "candidate", plan
    worker.normalize(4096, memory_snapshots(bound=True, **options), revision="r1")
    worker.analyze_semantics(revision="r1")
    result = worker.verify_refinement(plan)
    assert not result["accepted"] and result["reason"] == "memory-observations-changed", result


@pytest.mark.parametrize("options", [{"copy_count": 40}, {"unsupported": True}])
def test_unknown_or_oversized_expression_abstains_instead_of_trusting_matching_ids(worker, options):
    plan = prepare(worker, **options)
    assert plan["status"] == "abstain" and plan["reasons"] == ["unsupported-memory-expression"], plan


def test_byte_slice_rule_never_uses_an_inconsistent_image_endianness(worker):
    worker.begin({"binary_sha256": CONTEXT.binary_sha256, "architecture": "x86", "bits": 64, "byte_order": "big"})
    plan = prepare(worker)
    assert plan["status"] == "abstain" and plan["reasons"] == ["unsupported-or-untrusted-engine-context"]
