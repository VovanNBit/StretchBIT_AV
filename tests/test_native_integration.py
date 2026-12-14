"""Этап6: engine bindings, conservative отказы и изоляция baseline."""
import copy
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzer import native_integration as integration
from analyzer import rizin
from analyzer.native_worker import NativeWorker, NativeWorkerError
from tests.test_native_model import CONTEXT, artifact, fixture
from tests.test_native_semantics import flow_xml


@pytest.fixture
def worker():
    path = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER", integration.INTEGRATION_WORKER))
    if os.name != "nt" or not path.is_file():
        pytest.skip("Build stage6 worker")
    with NativeWorker(path) as value:
        if "engine_refinement" not in value.hello:
            pytest.skip("Worker has no engine refinement")
        value.begin(CONTEXT)
        yield value


def snapshots(*, bound=False, header_only=False, local_type="int64_t", name="probe", machine="8b4104"):
    xml = flow_xml(parameter_type="double" if bound else "undefined8", return_type="double",
                   location=4608 if bound and not header_only else 8)
    if not bound or header_only:
        xml = xml.replace(
            b'</varnodes>', b'<addr space="register" offset="4608" size="8" ref="4" input="true"/>'
            b'<addr space="const" offset="0" size="8" ref="99"/></varnodes>')
        xml = xml.replace(b'<addr ref="1"/><addr ref="1"/></op>', b'<addr ref="4"/><addr ref="4"/></op>').replace(
            b'<void/><addr ref="1"/><addr ref="2"/>', b'<void/><addr ref="99"/><addr ref="2"/>')
    rows = [a for a in fixture() if a.channel in {"afij", "afbj", "aoj"}]
    rows[0] = artifact("afij", [{"offset": 4096, "name": name, "bits": 64, "size": 4}])
    ops = json.loads(rows[2].raw)
    ops[0]["bytes"] = machine
    rows[2] = artifact("aoj", ops)
    variables = {"stack": [{"name": "local", "arg": False, "type": local_type,
                            "storage": {"type": "stack", "stack": 8}}]}
    if not bound:
        variables["reg"] = [{"name": "arg1", "arg": True, "type": "int64_t",
                              "storage": {"type": "reg", "reg": "rcx"}}]
    return rows + [artifact("afvlj", variables), artifact("afsj", {"ret": "void", "cc": "ms", "args": []}),
                   artifact("pdgx", xml)]


def engine_context(rows):
    return {"binary_sha256": CONTEXT.binary_sha256, "format": "pe", "language": "x86:LE:64:default:windows",
            "calling_convention": "ms", "fresh_baseline": True, "pdb_loaded": False,
            "afvlj_sha256": hashlib.sha256(next(a.raw for a in rows if a.channel == "afvlj")).hexdigest()}


def prepare(worker):
    rows = snapshots()
    worker.normalize(4096, rows)
    worker.analyze_semantics()
    return worker.plan_refinement(4096, engine_context(rows))


def test_plan_and_verify_real_ssa_binding_without_mutating_history(worker):
    plan = prepare(worker)
    assert plan["status"] == "candidate", plan
    assert plan["required_fp_slots"] == [{"index": 0, "type": "float64"}]
    assert plan["source_arity_asserted"] is False and plan["proof"]
    before = worker.export()
    assert worker.plan_refinement(4096, plan["engine_context"]) == plan
    assert worker.export() == before
    r0 = worker.semantic()
    worker.normalize(4096, snapshots(bound=True), revision="r1")
    worker.analyze_semantics(revision="r1")
    result = worker.verify_refinement(plan)
    assert result["accepted"], result
    assert result["checks"][0]["ssa_input_bound_to_parameter"]
    assert result["source_equivalence_proven"] is False
    assert worker.semantic("r0") == r0
    worker.request("validate")


@pytest.mark.parametrize(("key", "value"), [
    ("format", "elf"), ("calling_convention", "amd64"), ("language", "x86:LE:64:default:gcc"),
    ("fresh_baseline", False), ("pdb_loaded", True), ("binary_sha256", "0" * 64),
    ("afvlj_sha256", "0" * 64),
])
def test_planner_rejects_untrusted_or_stale_context(worker, key, value):
    prepare(worker)
    context = engine_context(snapshots())
    context[key] = value
    assert worker.plan_refinement(4096, context)["status"] == "abstain"


@pytest.mark.parametrize("change", ["header", "name", "machine", "locals"])
def test_verifier_rejects_header_only_and_unrelated_mutations(worker, change):
    plan = prepare(worker)
    options = {"header_only": True} if change == "header" else {
        "name": {"name": "renamed"}, "machine": {"machine": "909090"}, "locals": {"local_type": "double"}
    }[change]
    worker.normalize(4096, snapshots(bound=True, **options), revision="r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["accepted"] is False


def test_tampered_plan_and_unknown_revision_are_rejected(worker):
    plan = prepare(worker)
    worker.normalize(4096, snapshots(bound=True), revision="r1")
    worker.analyze_semantics(revision="r1")
    for key, value in [("actions", []), ("required_fp_slots", []), ("required_return", "float32"),
                       ("locals_before", []), ("plan_sha256", "0" * 64)]:
        tampered = dict(plan, **{key: value})
        assert worker.verify_refinement(tampered)["accepted"] is False
    with pytest.raises(NativeWorkerError, match="Unknown revision"):
        worker.plan_refinement(4096, plan["engine_context"], revision="missing")


@pytest.mark.parametrize("mode", ["no-conflict", "typed", "unsafe-name", "partial", "non-leaf"])
def test_planner_abstains_without_safe_complete_conflict(worker, mode):
    rows = snapshots(bound=mode == "no-conflict")
    if mode == "typed":
        rows = [artifact("afsj", {"ret": "double", "args": []}) if a.channel == "afsj" else a for a in rows]
    if mode == "unsafe-name":
        rows = [artifact("afvlj", {"reg": [{"name": "arg; q!", "arg": True, "type": "int64_t",
                                           "storage": {"type": "reg", "reg": "rcx"}}]})
                if a.channel == "afvlj" else a for a in rows]
    if mode in {"partial", "non-leaf"}:
        rows = [artifact("pdgx", a.raw.replace(b'code="47"', b'code="7"') if mode == "non-leaf" else a.raw,
                         complete=mode != "partial") if a.channel == "pdgx" else a for a in rows]
    worker.normalize(4096, rows)
    worker.analyze_semantics()
    assert worker.plan_refinement(4096, engine_context(rows))["status"] == "abstain"


@pytest.mark.parametrize("mode", ["unsafe", "duplicate", "stale", "local", "malformed", "bad-address"])
def test_transport_rejects_entire_action_list_before_mutation(mode):
    raw = json.dumps({"reg": [{"name": "arg1", "arg": True, "type": "int64_t",
                               "storage": {"type": "reg", "reg": "rcx"}}]}).encode()
    action = {"name": "arg1", "kind": "unlock-auto-parameter-binding", "type": "int64_t",
              "storage": {"type": "reg", "reg": "rcx"}}
    plan = {"address": 4096, "engine_context": {"afvlj_sha256": hashlib.sha256(raw).hexdigest()},
            "actions": [action]}
    if mode == "unsafe":
        plan["actions"].append(dict(action, name="arg; q!"))
    elif mode == "duplicate":
        plan["actions"].append(copy.deepcopy(action))
    elif mode == "local":
        action["storage"] = {"type": "stack", "stack": 8}
    elif mode == "malformed":
        plan["actions"].append(None)
    elif mode == "bad-address":
        plan["address"] = True
    commands = []

    def command(cmd):
        commands.append(cmd)
        return SimpleNamespace(stdout=b"{}" if mode == "stale" else raw)

    with pytest.raises(ValueError):
        integration._validated_actions(plan, raw, SimpleNamespace(command=command))
    assert all(c.startswith("afvlj @ ") for c in commands)


@pytest.mark.parametrize("return_type", ["void", "bool", "int32_t"])
def test_fp_parameter_refinement_preserves_nonfloating_return_contract(worker, return_type):
    def rows(bound):
        return [artifact("pdgx", a.raw.replace(b'<typeref name="double"/></returnsym>',
                                             f'<typeref name="{return_type}"/></returnsym>'.encode()))
                if a.channel == "pdgx" else a for a in snapshots(bound=bound)]
    before = rows(False)
    worker.normalize(4096, before)
    worker.analyze_semantics()
    plan = worker.plan_refinement(4096, engine_context(before))
    assert plan["status"] == "candidate", plan
    worker.normalize(4096, rows(True), revision="r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["accepted"]


def test_verifier_preserves_unknown_return_description_not_just_null_type(worker):
    rows = [artifact("pdgx", a.raw.replace(b'<typeref name="double"/></returnsym>',
                                         b'<typeref name="bool"/></returnsym>'))
            if a.channel == "pdgx" else a for a in snapshots()]
    worker.normalize(4096, rows)
    worker.analyze_semantics()
    plan = worker.plan_refinement(4096, engine_context(rows))
    assert plan["status"] == "candidate"
    worker.normalize(4096, snapshots(bound=True), revision="r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["reason"] == "return-contract-changed"


def test_verifier_rejects_changed_memory_observations(worker):
    plan = prepare(worker)
    rows = snapshots(bound=True)
    rows = [artifact("pdgx", a.raw.replace(b'</varnodes>',
                b'<addr space="unique" offset="999" size="4" ref="50"/></varnodes>').replace(b'</block>',
                b'<op code="2"><seqnum offset="4098" uniq="77"/><addr ref="50"/>'
                b'<spaceid name="ram"/><addr ref="1"/></op></block>')) if a.channel == "pdgx" else a for a in rows]
    worker.normalize(4096, rows, revision="r1")
    worker.analyze_semantics(revision="r1")
    assert worker.verify_refinement(plan)["reason"] == "memory-observations-changed"


def x86_snapshots(*, bound=False, offset=4, constrained=True):
    xml = flow_xml(width=4, location=offset, parameter_type="float" if bound else "undefined4",
                   return_type="float80", code=47 if constrained else 1)
    xml = xml.replace(f'space="register" offset="{offset}"'.encode(),
                      f'space="stack" offset="{offset}"'.encode()).replace(b'__fastcall', b'__cdecl')
    variables = {} if bound else {"stack": [{"name": "arg_4h", "type": "int32_t", "arg": True,
                                            "storage": {"type": "stack", "stack": offset}}]}
    return [a for a in snapshots() if a.channel not in {"pdgx", "afvlj"}] + [
        artifact("pdgx", xml), artifact("afvlj", variables)]


@pytest.mark.parametrize(("offset", "constrained"), [(4, True), (12, True), (0, True), (20, True), (4, False)])
def test_x86_remains_fail_closed_after_real_engine_calling_convention_drift(worker, offset, constrained):
    worker.begin(dict(binary_sha256=CONTEXT.binary_sha256, architecture="x86", bits=32, byte_order="little"))
    rows = x86_snapshots(offset=offset, constrained=constrained)
    context = dict(engine_context(rows), language="x86:LE:32:default:windows", calling_convention="cdecl")
    worker.normalize(4096, rows)
    worker.analyze_semantics()
    plan = worker.plan_refinement(4096, context)
    assert plan["status"] == "abstain" and plan["reasons"] == ["unsupported-or-untrusted-engine-context"]


@pytest.mark.parametrize("reason", ["abstain", "verify-failed", "worker-error", "mutation-error",
                                  "warning-replaced", "accepted"])
def test_private_session_and_baseline_fallback(monkeypatch, tmp_path, reason):
    path = tmp_path / "input.bin"
    path.write_bytes(b"fixture")
    digest = hashlib.sha256(b"fixture").hexdigest()
    baseline = rizin.Decompilation("rizin-standard-v1", 4096, b"original", "original", ("old",), "baseline", 0)
    candidate = rizin.Decompilation(integration.PROFILE, 4096, b"engine-candidate", "engine-candidate",
                                    ("new",) if reason == "warning-replaced" else ("old",), "candidate", 0)
    state = {"closed": False, "mutations": []}
    raw = b'{"reg":[{"name":"arg1","arg":true,"type":"int64_t","storage":{"type":"reg","reg":"rcx"}}]}'

    class Engine:
        input_sha256 = digest
        stderr_truncated = False
        stderr_error = ""
        diagnostics = "complete session diagnostics including post-capture"

        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            state["closed"] = True

        def functions(self):
            return [{"addr": 4096}]

        def decompile_result(self, _address):
            return candidate if state["mutations"] else baseline

        def cmd(self, cmd):
            return {"iIj": '{"arch":"x86","bits":64,"class":"PE64"}',
                    "pdgss": "x86:LE:64:default:windows", "afc @ 0x1000": "ms"}[cmd]

        def command(self, cmd):
            if cmd.startswith("afv- "):
                state["mutations"].append(cmd)
                if reason == "mutation-error":
                    raise rizin.RizinError("mutation failed")
            return SimpleNamespace(stdout=raw)

    class Worker:
        hello = {"engine_refinement": "rizin-parameter-unlock-v1"}

        def __init__(self, *_args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def begin(self, *_args):
            if reason == "worker-error":
                raise NativeWorkerError("bounded failure")

        def request(self, *_args, **_kwargs):
            pass

        def analyze_semantics(self, **_kwargs):
            pass

        def plan_refinement(self, address, context):
            return {"schema": "native-engine-refinement-v1", "profile": integration.PROFILE,
                    "address": address, "binary_sha256": digest, "engine_context": context,
                    "status": "abstain" if reason == "abstain" else "candidate",
                    "actions": [{"name": "arg1", "kind": "unlock-auto-parameter-binding", "type": "int64_t",
                                 "storage": {"type": "reg", "reg": "rcx"}}]}

        def verify_refinement(self, _plan):
            return {"accepted": reason in {"warning-replaced", "accepted"}, "reason": "ssa-binding-check"}

    monkeypatch.setattr(rizin, "RizinSession", Engine)
    monkeypatch.setattr(integration, "NativeWorker", Worker)
    monkeypatch.setattr(integration, "_capture", lambda *_args: ([], raw))
    monkeypatch.setattr(rizin, "session", lambda *_args: pytest.fail("Must not use global registry"))
    result = integration.decompile_experimental(path, 4096)
    if reason == "accepted":
        assert result.applied and result.code == "engine-candidate"
        assert result.result.diagnostics == Engine.diagnostics
    else:
        assert result.result is baseline and not result.applied and result.code == "original"
    assert result.diagnostics == Engine.diagnostics
    assert state["closed"]
    assert bool(state["mutations"]) == (reason in {"verify-failed", "mutation-error", "warning-replaced", "accepted"})
