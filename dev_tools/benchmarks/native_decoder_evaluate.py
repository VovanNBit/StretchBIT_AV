"""Оценка двух native decoders по ручным fixtures; consensus не считается истиной."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer.native_model import ImageContext, ObservationModel
from analyzer.native_normalize import Artifact
from analyzer.native_worker import NativeWorker
from bench.native_accuracy import decoder_fixture_score, decoder_rows


def run(executable):
    oracle_path = ROOT / "bench/native_cases/decoder_oracles.json"
    oracle_data = json.loads(oracle_path.read_text(encoding="utf-8"))
    report = {"schema": "finite-decoder-accuracy-v1", "cases": [],
              "oracle_sha256": hashlib.sha256(oracle_path.read_bytes()).hexdigest(),
              "scope": oracle_data["scope"], "arbitrary_binary_accuracy": None,
              "native_function_boundary_discovery_accuracy": None}
    with NativeWorker(executable) as worker:
        report["build"] = worker.manifest
        for oracle in oracle_data["cases"]:
            worker.begin(ImageContext("a" * 64, "x86", oracle["bits"], "little"))
            raw = bytes.fromhex(oracle["hex"])
            artifact = Artifact("aoj", "aoj coarse-input-fixture", json.dumps([
                {"addr": 4096, "size": len(raw), "bytes": raw.hex()}]).encode(),
                oracle["name"], True, "manual-fixture-v1")
            worker.normalize(4096, [artifact])
            worker.observe_x86(4096)
            model = worker.export()
            ObservationModel.from_dict(model).validate()
            case = {"name": oracle["name"], "engines": {}}
            for name in ("zydis", "capstone"):
                rows = decoder_rows(model, name)
                result = decoder_fixture_score(oracle, rows)
                result["rows"] = list(rows.values())
                result["expected_unknown"] = oracle.get("expect_unknown", False)
                result["unknown_correct"] = (
                    rows.get(4096, {}).get("state") == "unknown") if oracle.get("expect_unknown") else None
                first = rows.get(4096, {})
                result["prefix_repeat_correct"] = (
                    first.get("repeat") == oracle["repeat"]) if "repeat" in oracle else None
                result["lock_correct"] = (first.get("lock") == oracle["lock"]) if "lock" in oracle else None
                result["mandatory_prefix_correct"] = (
                    any(p["byte"] == oracle["mandatory_prefix"] and p["role"] == "mandatory"
                        for p in first.get("prefix_roles", []))
                    if name == "zydis" and "mandatory_prefix" in oracle else None)
                memory = next((o for o in first.get("operands", []) if o.get("kind") == "mem"), {})
                result["memory_fields_correct"] = (
                    all(memory.get(k) == v for k, v in oracle["memory"].items())) if "memory" in oracle else None
                result["counter_not_written"] = (
                    not set(oracle.get("forbidden_writes", [])) & set(first.get("register_writes", [])))
                result["direct_targets_correct"] = all(
                    rows.get(4096 + int(offset), {}).get("branch_target") == 4096 + target
                    for offset, target in oracle.get("targets", {}).items())
                case["engines"][name] = result
            report["cases"].append(case)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out уже существует")
    result = run(args.worker)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
