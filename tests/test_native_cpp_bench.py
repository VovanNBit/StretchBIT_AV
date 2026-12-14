"""Transcript preparation must not follow untrusted manifest paths or execute commands."""
from dataclasses import asdict
import hashlib
import json

import pytest

from bench.native_cpp import prepare_case
from tests.test_native_model import CONTEXT, fixture


def _case(tmp_path):
    root = tmp_path / "x64-Od-none"
    root.mkdir()
    commands = []
    for n, item in enumerate(fixture()):
        filename = f"{n}.stdout"
        (root / filename).write_bytes(item.raw)
        commands.append({"command": item.command, "stdout": filename,
                         "sha256": hashlib.sha256(item.raw).hexdigest(), "status": "complete"})
    data = {"arch": "x64", "binary_sha256": CONTEXT.binary_sha256,
            "commands": commands, "functions": [{"address": 4096}]}
    (root / "case.json").write_text(json.dumps(data), encoding="utf-8")
    return root, data


def test_prepared_input_preserves_all_raw_artifact_envelopes(tmp_path):
    _case(tmp_path)
    data = prepare_case(tmp_path, "x64-Od-none", "test-fixture")
    assert data["context"] == asdict(CONTEXT)
    assert data["unassigned_aoj"] == 0
    assert len(data["functions"]) == 1
    assert len(data["functions"][0]["artifacts"]) == 8
    assert {a["producer"] for a in data["functions"][0]["artifacts"]} == {"test-fixture"}


def test_changed_transcript_is_not_compared_as_the_same_input(tmp_path):
    root, _ = _case(tmp_path)
    (root / "0.stdout").write_bytes(b"[]")
    with pytest.raises(ValueError, match="hash"):
        prepare_case(tmp_path, "x64-Od-none", "fixture")


@pytest.mark.parametrize("filename", ["../outside", r"C:\Windows\file", r"\\server\share\file", "/outside"])
def test_manifest_cannot_redirect_reads(tmp_path, filename):
    root, case = _case(tmp_path)
    case["commands"][0]["stdout"] = filename
    (root / "case.json").write_text(json.dumps(case), encoding="utf-8")
    with pytest.raises(ValueError):
        prepare_case(tmp_path, "x64-Od-none", "fixture")
