"""Opt-in observer gate: unchanged sampler/reference/workload, additive facts validated separately."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer.native_model import ObservationModel
from analyzer.native_profile import fingerprint_tree
from analyzer.native_worker import NativeWorker
import bench.native_cpp as replay
from bench.native_artifacts import compact, read_bytes, register_root

CHANNELS = {"zydis", "capstone", "decoder-comparison"}


class ObservedWorker(NativeWorker):
    def request(self, operation, *, timeout=None, **data):
        result = super().request(operation, timeout=timeout, **data)
        if operation != "normalize":
            return result
        normal = self.last_metrics.copy()
        observed = super().request("observe_x86", address=data["address"], revision=data["revision"], timeout=timeout)
        metrics = self.last_metrics.copy()
        for key in ("compute_ms", "round_trip_ms", "request_encode_ms", "response_json_decode_ms",
                    "request_bytes", "response_bytes"):
            metrics[key] = metrics.get(key, 0) + normal.get(key, 0)
        metrics["observer_compute_ms"] = self.last_metrics["compute_ms"]
        metrics["observer_classifications"] = observed.get("classifications", {})
        self.last_metrics = metrics
        return result


def unchanged_base(base, observed):
    checks = {"context": base["context"] == observed["context"],
              "revisions": base["revisions"] == observed["revisions"]}
    for key in ("facts", "entities", "sources", "issues"):
        expected = {row["id"]: row for row in base[key]}
        selected = {row["id"]: row for row in observed[key] if row["id"] in expected}
        checks[key] = expected == selected
        if key == "facts":
            checks["only_observer_facts_added"] = all(f["id"] in expected or f["channel"] in CHANNELS
                                                    for f in observed[key])
    return checks


def run(input_dir, out, executable, repeats, warmups):
    if out.exists() or not 1 <= repeats <= 100 or not 0 <= warmups <= 10:
        raise ValueError("New output and valid repetitions required")
    cases = [(json.loads(p.read_text(encoding="utf-8")), p) for p in sorted(input_dir.glob("*.json"))]
    if len(cases) != 12:
        raise ValueError("Expected accepted 12-case matrix")
    out.mkdir(parents=True)
    register_root(out)
    original = replay.NativeWorker
    replay.NativeWorker = ObservedWorker
    report = {"kind": "native-independent-decoder-benchmark", "status": "running", "cases": [], "trials": [],
              "repeats": repeats, "warmups": warmups, "semantic_accuracy": None,
              "metric": "incremental_private_peak_bytes", "sample_interval_ms": 5, "gate_max_ratio": 1.10,
              "base_model_parity": "additive projection, not full equality to decoder-free Python",
              "worker_build": json.loads(executable.with_name("build.json").read_text(encoding="utf-8")),
              "implementation": {}}
    baseline = json.loads((ROOT / "reports/native/stage12-20261210/baseline-final/summary.json").read_text(
        encoding="utf-8"))["environment"]
    checks = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == baseline["implementation"][name]
              for name in ("analyzer/rizin.py", "analyzer/native_profile.py")}
    checks["engine_bundle"] = fingerprint_tree(ROOT / "tools/bin/rizin")["sha256"] == baseline["engine"]["sha256"]
    report["baseline_checks"] = checks
    report["baseline_modified"] = not all(checks.values())
    if report["baseline_modified"]:
        raise ValueError("Baseline changed")
    for name in ("analyzer/native_model.py", "analyzer/native_normalize.py", "analyzer/native_pcode.py",
                 "analyzer/native_correlate.py", "bench/native_cpp.py", "analyzer/native_worker.py",
                 "dev_tools/benchmarks/native_decoder_bench.py"):
        raw = (ROOT / name).read_bytes()
        report["implementation"][name] = hashlib.sha256(raw).hexdigest()
        target = out / "implementation" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    try:
        for case, path in cases:
            replay.run_reference(path, out / "parity" / case["id"] / "python", history=True)
            metrics = replay.run_native(case, executable, out / "parity" / case["id"] / "observer", history=True)
            checks = {}
            for name in ("model.json", "history-model.json"):
                base = json.loads(read_bytes(out / "parity" / case["id"] / "python" / name))
                observed = json.loads(read_bytes(out / "parity" / case["id"] / "observer" / name))
                checks[name] = unchanged_base(base, observed)
                restored = ObservationModel.from_dict(observed)
                restored.validate()
                revision = "r1" if name == "history-model.json" else "r0"
                expected_hash = metrics["history_semantic_sha256" if revision == "r1" else "semantic_sha256"]
                if restored.semantic_digest(revision) != expected_hash:
                    raise ValueError("Extended C++ semantic projection differs from Python schema/reference")
            report["cases"].append({"id": case["id"], "functions": len(case["functions"]), "facts": metrics["facts"],
                                    "checks": checks, "model_sha256": metrics["model_sha256"],
                                    "semantic_sha256": metrics["semantic_sha256"]})
            if not all(all(c.values()) for c in checks.values()):
                raise ValueError("Observer changed existing base data")
            print(case["id"], checks, flush=True)
        for iteration in range(-warmups, repeats):
            for case, path in cases:
                order = ("python", "observer") if iteration % 2 == 0 else ("observer", "python")
                pair = {}
                for name in order:
                    pair[name] = replay.run_reference(path) if name == "python" else replay.run_native(case, executable)
                expected = next(c for c in report["cases"] if c["id"] == case["id"])
                if pair["observer"]["model_sha256"] != expected["model_sha256"]:
                    raise ValueError("Observer digest changed during timing")
                if iteration >= 0:
                    report["trials"].append({"iteration": iteration, "case": case["id"], "order": order, **pair})
            (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"observer matrix {iteration + 1}/{repeats}", flush=True)
        report["performance"] = {}
        for name in ("python", "observer"):
            samples = [t[name] for t in report["trials"]]
            report["performance"][name] = {
                "matrix_core_ms": replay.distribution([sum(t[name]["core_ms"] for t in report["trials"]
                                                          if t["iteration"] == n) for n in range(repeats)]),
                "incremental_private_peak_bytes": replay.distribution([
                    t["supervisor_and_child_memory"]["incremental_private_peak_bytes"] for t in samples]),
                "aggregate_private_peak_bytes": replay.distribution([
                    t["supervisor_and_child_memory"]["aggregate_private_peak_bytes"] for t in samples]),
                "peak_pagefile_bytes": replay.distribution([t["memory"]["peak_pagefile_bytes"] for t in samples]),
                "peak_working_set_bytes": replay.distribution([t["memory"]["peak_working_set_bytes"] for t in samples])}
        report["gate_ratio"] = (report["performance"]["observer"]["incremental_private_peak_bytes"]["median"] /
                                report["performance"]["python"]["incremental_private_peak_bytes"]["median"])
        report["gate_passed"] = report["gate_ratio"] <= 1.10
        report["implementation_unchanged"] = all(hashlib.sha256((ROOT / p).read_bytes()).hexdigest() == h
                                                for p, h in report["implementation"].items())
        if not report["implementation_unchanged"]:
            raise ValueError("Implementation changed during measurement")
        report["status"] = "complete"
    except Exception as exc:
        report["status"], report["error"] = "failed", f"{type(exc).__name__}: {exc}"
        raise
    finally:
        replay.NativeWorker = original
        (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=3)
    args = parser.parse_args()
    result = run(args.input, args.out, args.worker, args.repeats, args.warmups)
    compact(args.out)
    print("Observer memory gate:", result["gate_passed"], result["gate_ratio"])


if __name__ == "__main__":
    main()
