"""C++23 replay parity and bounded-process regressions. Samples are never executed."""
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import threading
import time
import xml.etree.ElementTree as ET

import pytest

from analyzer.native_model import canonical
from analyzer.native_normalize import Artifact, normalize_function
from analyzer.native_worker import (
    DEFAULT_WORKER, NativeWorker, NativeWorkerError, WorkerLimits, _Process,
)
from tests.test_native_model import CONTEXT, XML, artifact, fixture, renumber_xml


@pytest.fixture(scope="module")
def worker_path():
    path = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER", DEFAULT_WORKER))
    if os.name != "nt" or not path.is_file():
        pytest.skip("Build C++23 worker with dev_tools/decompiler/build_analysis_worker.py")
    return path


@pytest.fixture
def worker(worker_path):
    with NativeWorker(worker_path) as value:
        value.begin(CONTEXT)
        yield value


def assert_parity(worker, artifacts, *, model=None, revision="r0"):
    model = normalize_function(CONTEXT, 4096, artifacts, model=model, revision=revision)
    worker.normalize(4096, artifacts, revision=revision)
    assert worker.export() == model.to_dict()
    assert worker.semantic(revision) == model.semantic_dict(revision)
    assert worker.request("validate") == {"valid": True}
    return model


@pytest.mark.parametrize("value", [
    None, True, 1, -1, 2**64 - 1, 2**100, -2**100,
    -0.0, 1.0, 1e-5, 1e-4, 1e15, 1e16, 1.2345678901234567, 5e-324,
    {"я": "😀\n\x00", "a": [True, 1, "é", "\ud800"]},
])
def test_python_canonical_bytes_and_sha(worker, value):
    result = worker.request("canonical", value=value)
    expected = canonical(value)
    assert result == {"canonical": expected, "sha256": hashlib.sha256(expected.encode()).hexdigest()}


def test_deterministic_float_and_nested_value_corpus(worker):
    rng = random.Random(231144)
    values = []
    for _ in range(1000):
        value = struct.unpack("<d", rng.randbytes(8))[0]
        if value == value and abs(value) != float("inf"):
            values.append(value)
    data = {"floats": values, "bigints": [2**n - 1 for n in range(0, 257, 7)],
            "unicode": ["😀", "\ud800", "\udfff", "\x7f", "Ω"]}
    assert worker.request("canonical", value=data)["canonical"] == canonical(data)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-32", "utf-32-be"])
def test_unicode_json_transcript_encodings_match(worker, encoding):
    data = [{"offset": 4096, "name": "проба😀", "bits": 64, "size": 4}]
    assert_parity(worker, [artifact("afij", json.dumps(data, ensure_ascii=False).encode(encoding))])


def test_bigint_storage_metadata_is_not_truncated(worker):
    data = [artifact("afbj", [{"addr": 4096, "size": 4, "ninstr": 2, "jump": "0x10000000000000000"}]),
            artifact("afxj", [{"from": "0x10000000000000000", "to": 2**100, "type": "CALL"}])]
    # A huge xref value is data, not a dereferenced address. No instruction stream is present.
    assert_parity(worker, data)


@pytest.mark.parametrize("text", ["0x_10", " -0x10", "+0x10", " 1_000 ", "-1_000", "0x10000000000000000"])
def test_legacy_integer_spelling_matches(worker, text):
    assert_parity(worker, [artifact("afxj", [{"from": text, "to": 8192, "type": "CALL"}])])


@pytest.mark.parametrize("text", ["\ud800", "я\ud800\ud801"])
def test_invalid_code_unicode_is_not_hashed_as_valid_utf8(worker, text):
    assert_parity(worker, [artifact("pdgj", {"code": text})])


def test_full_model_and_provenance_match(worker):
    assert worker.hello["standard"] == "C++23"
    assert worker.hello["privilege"] == "non-elevated-non-SYSTEM"
    assert worker.hello["max_facts"] == 500000
    assert_parity(worker, fixture())
    assert worker.memory()["job_peak_commit_bytes"] > 0


def test_history_changed_unchanged_and_missing_inputs(worker):
    model = assert_parity(worker, fixture())
    repeated = fixture()[:-1] + [artifact("pdgx", renumber_xml(XML))]
    model = assert_parity(worker, list(reversed(repeated)), model=model, revision="r1")
    changed = fixture()
    changed[0] = artifact("afij", [{"offset": 4096, "name": "renamed", "bits": 64, "size": 4}])
    model = assert_parity(worker, changed, model=model, revision="r2")
    assert_parity(worker, [changed[0]], model=model, revision="r3")
    assert worker.semantic("r0") == model.semantic_dict("r0")
    with pytest.raises(NativeWorkerError, match="immutable"):
        worker.normalize(4096, fixture(), revision="r0")
    assert worker.export() == model.to_dict()  # rejected transaction does not modify old revisions


def test_restore_and_evidence_validation(worker):
    model = normalize_function(CONTEXT, 4096, fixture())
    worker.request("restore", model=model.to_dict())
    assert worker.export() == model.to_dict()
    broken = copy.deepcopy(model.to_dict())
    broken["facts"][0]["history"][0]["claims"][0]["evidence"][0]["source"] = "missing"
    with pytest.raises(NativeWorkerError, match="evidence"):
        worker.request("restore", model=broken)
    assert worker.export() == model.to_dict()


@pytest.mark.parametrize("channel,value,complete", [
    ("aoj", b'{"missing":true}', True), ("aoj", [None], True),
    ("afbj", [{"size": 4}], True), ("pdgx", b"<broken", True),
    ("pdgx", b'<!DOCTYPE x [<!ENTITY x "x">]><result/>', True),
    ("pdgx", b"<partial", False),
    ("afij", b"", True), ("afij", b"[", True), ("afij", b'{"a":', True),
    ("aoj", b"NaN", True), ("aoj", b"[] trailing", True),
    ("pdgx", b"<result><wrong/></result>", True),
])
def test_malformed_partial_and_unknown_values_match(worker, channel, value, complete):
    assert_parity(worker, [artifact(channel, value, complete=complete)])


@pytest.mark.parametrize("conflict", [True, False])
def test_constraints_do_not_choose_a_winner(worker, conflict):
    data = fixture()
    data[1] = artifact("afbj", [{"addr": 4096, "size": 2, "ninstr": 2, "jump": 4097}])
    if conflict:
        data.append(artifact("aoj", [{"addr": 4096, "size": 2, "bytes": "90"}],
                             command="aoj 1 @ 0x1000"))
    assert_parity(worker, data)


def test_incoming_edges_switch_utf8_spans_and_stack(worker):
    root = ET.fromstring(XML)
    ast = root.find(".//ast")
    block = ET.SubElement(ast, "block", index="8")
    r = ET.SubElement(block, "rangelist")
    ET.SubElement(r, "range", space="ram", first="0x1010", last="0x1010")
    incoming = ET.SubElement(ast, "blockedge", index="8")
    ET.SubElement(incoming, "edge", end="0", rev="7")
    data = fixture()[:-1] + [artifact("pdgx", ET.tostring(root))]
    data[1] = artifact("afbj", [{"addr": 4096, "size": 4, "ninstr": 2,
                               "switch_op": {"cases": [{"value": 7, "jump": 4112}]}}])
    data[-2] = artifact("pdgj", {"code": "яx", "annotations": [
        {"start": 2, "end": 3, "type": "offset", "offset": 4096},
        {"start": 1, "end": 2, "type": "offset", "offset": 4096}]})
    assert_parity(worker, data)


def test_json_and_xml_depth_limits_match(worker):
    raw = b"[" * 130 + b"0" + b"]" * 130
    model = assert_parity(worker, [artifact("aoj", raw)])
    assert any(i["code"] == "invalid-artifact" for i in model.issues.values())
    raw = b"<a>" * 130 + b"</a>" * 130
    assert_parity(worker, [artifact("pdgx", raw)], model=model, revision="r1")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_encoded_doctype_is_blocked_without_resolving_entities(worker, tmp_path, encoding):
    secret = tmp_path / "not-read.txt"
    secret.write_text("MUST_NOT_APPEAR", encoding="utf-8")
    raw = (f'<?xml version="1.0" encoding="{encoding}"?><!DOCTYPE a [<!ENTITY x SYSTEM "' +
           secret.as_uri() + '">]><result>&x;</result>').encode(encoding)
    worker.normalize(4096, [artifact("pdgx", raw)])
    model = worker.export()
    assert "DTD/entities are not allowed" in canonical(model)
    assert "MUST_NOT_APPEAR" not in canonical(model)


def test_json_and_xml_node_budgets_are_enforced(worker):
    raw = b"[" + b"0," * 300000 + b"0]"
    model = assert_parity(worker, [artifact("aoj", raw)])
    raw = b"<result>" + b"<a/>" * 150000 + b"</result>"
    assert_parity(worker, [artifact("pdgx", raw)], model=model, revision="r1")


def test_artifact_command_and_locator_are_evidence_not_execution(worker, tmp_path):
    target = tmp_path / "must-not-exist"
    item = Artifact("unknown", f'!cmd /c echo bad > "{target}"', b"{}", str(target), True, "test")
    assert_parity(worker, [item])
    assert not target.exists()


def _large_artifact():
    return artifact("aoj", [{"addr": 4096 + n, "size": 1, "bytes": "90"}
                            for n in range(30000)])


def test_deadline_kills_only_owned_session(worker_path):
    with NativeWorker(worker_path) as worker:
        worker.begin(CONTEXT)
        started = time.monotonic()
        with pytest.raises(NativeWorkerError) as error:
            worker.normalize(4096, [_large_artifact()], timeout=0.001)
        assert error.value.category == "timeout"
        assert time.monotonic() - started < 5
        assert worker._closed


def test_cancel_is_bounded_and_does_not_leave_reusable_partial_state(worker_path):
    with NativeWorker(worker_path) as worker:
        worker.begin(CONTEXT)
        sent = threading.Event()
        enqueue = worker._enqueue

        def capture(msg, **kwargs):
            result = enqueue(msg, **kwargs)
            if msg["op"] == "normalize":
                sent.set()
            return result

        worker._enqueue = capture
        errors = []

        def run():
            try:
                worker.normalize(4096, [_large_artifact()])
            except NativeWorkerError as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        assert sent.wait(5)
        assert worker.cancel()
        thread.join(5)
        assert not thread.is_alive()
        assert errors and errors[0].category == "cancelled"
        assert worker._closed


def test_job_memory_limit_and_allocation_failure_are_bounded(worker_path):
    with NativeWorker(worker_path, limits=WorkerLimits(memory_bytes=32 * 1024**2)) as worker:
        worker.begin(CONTEXT)
        with pytest.raises(NativeWorkerError) as error:
            worker.normalize(4096, [_large_artifact()])
        assert error.value.category in {"resource-limit", "worker-crash"}
        assert worker._closed


def test_worker_death_is_isolated_and_reported(worker):
    assert worker._process.k.TerminateProcess(worker._process.handle, 99)  # only this test's child
    with pytest.raises(NativeWorkerError) as error:
        worker.request("ping", value="alive?")
    assert error.value.category == "worker-crash"


@pytest.mark.parametrize("payload", [
    struct.pack("<I", 0), struct.pack("<I", 16 * 1024**2 + 1),
    struct.pack("<I", 1) + b"!", struct.pack("<I", 4) + b"null",
])
def test_bad_ipc_frame_terminates_owned_process(worker_path, payload):
    import _winapi

    process = _Process(worker_path, WorkerLimits())
    try:
        size = struct.unpack("<I", NativeWorker._exact(process.stdout, 4))[0]
        hello = json.loads(NativeWorker._exact(process.stdout, size))
        assert hello["status"] == "ready"
        process.stdin.write(payload)
        assert _winapi.WaitForSingleObject(process.handle, 3000) == 0
        assert _winapi.GetExitCodeProcess(process.handle) != 0
    finally:
        process.close()


@pytest.mark.parametrize("limits", [
    WorkerLimits(operation_timeout=float("nan")), WorkerLimits(memory_bytes=-1),
    WorkerLimits(memory_bytes=2**40), WorkerLimits(cpu_seconds=0),
])
def test_invalid_limits_are_rejected_before_launch(limits):
    with pytest.raises(ValueError):
        limits.validate()


def test_unknown_operations_and_reserved_control_fields_are_not_forwarded(worker):
    with pytest.raises(ValueError, match="операция"):
        worker.request("execute")
    with pytest.raises(ValueError, match="Зарезервированные"):
        worker.request("ping", op="close")
    assert worker.request("ping", value="still alive") == "still alive"


def test_deterministic_corrupted_bytes_corpus_is_safe(worker):
    rng = random.Random(231144)
    seed = json.dumps([{"addr": 4096, "size": 1, "bytes": "90", "rzil": {"opcode": "empty"}}]).encode()
    for revision in range(64):
        raw = bytearray(seed)
        raw[rng.randrange(len(raw))] = rng.randrange(256)
        worker.normalize(4096, [artifact("aoj", bytes(raw))], revision=f"r{revision}")
        assert worker.request("validate") == {"valid": True}
    assert len(worker.export()["revisions"]) == 64


def test_native_worker_entrypoint_denies_elevated_parent_before_launch(worker_path, monkeypatch):
    import analyzer.native_worker as client

    def deny():
        raise NativeWorkerError("SYSTEM/elevated refused", category="security-error")

    monkeypatch.setattr(client, "_ordinary_token", deny)
    with pytest.raises(NativeWorkerError) as error:
        NativeWorker(worker_path)
    assert error.value.category == "security-error"


def test_streamed_snapshot_crosses_pages_without_changing_canonical_bytes(worker):
    items = [artifact("afij", [{"offset": 4096, "name": "я😀\n" * 25000}])]
    model = assert_parity(worker, items)
    assert len(canonical(model.to_dict())) > 256 * 1024
    before = worker.export()
    worker.normalize(4096, fixture(), revision="r1")
    assert worker.semantic("r0") == model.semantic_dict("r0")
    assert before == model.to_dict()


@pytest.mark.parametrize("damage", ["base64", "sequence", "hash", "count", "oversize", "missing"])
def test_stream_corruption_closes_session(worker, monkeypatch, damage):
    worker.normalize(4096, fixture())
    original = worker._wait_message

    def corrupt(deadline):
        while True:
            msg = original(deadline)
            if msg.get("status") == "chunk":
                if damage == "missing":
                    continue
                if damage == "base64":
                    msg["data_b64"] = "!!!!"
                elif damage == "sequence":
                    msg["sequence"] += 1
                elif damage == "oversize":
                    import base64
                    msg["data_b64"] = base64.b64encode(b"x" * (256 * 1024 + 1)).decode()
            if msg.get("status") == "complete":
                if damage == "hash":
                    msg["result"]["sha256"] = "0" * 64
                elif damage == "count":
                    msg["result"]["chunks"] = True
            return msg

    monkeypatch.setattr(worker, "_wait_message", corrupt)
    with pytest.raises(NativeWorkerError) as error:
        worker.export()
    assert error.value.category == "protocol-error"
    assert worker._closed
