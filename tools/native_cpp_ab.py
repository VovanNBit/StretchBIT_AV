"""Контрольный AB/BA accepted native/client против новых, отдельно от Python memory gate."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench.native_cpp import DEFAULT_WORKER, distribution, run_native


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accepted", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=20)
    parser.add_argument("--warmups", type=int, default=3)
    args = parser.parse_args()
    if args.out.exists() or not 1 <= args.repeats <= 100 or not 0 <= args.warmups <= 10:
        parser.error("Нужен новый --out и допустимое число repeats/warmups")
    client = load("accepted_native_client", args.accepted / "analyzer/native_worker.py")
    bench = load("accepted_native_bench", args.accepted / "bench/native_cpp.py")
    if hashlib.sha256((args.accepted / "bench/native_cpp.py").read_bytes()).digest() != hashlib.sha256(
            (ROOT / "bench/native_cpp.py").read_bytes()).digest():
        parser.error("Benchmark изменился")
    bench.NativeWorker = client.NativeWorker
    bench.ROOT = ROOT
    before_worker = args.accepted / "analysis-worker/analysis-worker.exe"
    prepared = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(args.input.glob("*.json"))]
    if len(prepared) != 12:
        parser.error("Нужны прежние 12 input cases")
    report = {"kind": "native-before-after-control", "status": "running", "trials": [],
              "repeats": args.repeats, "warmups": args.warmups,
              "caveat": "Additional control, NOT a replacement for Python-reference memory gate.",
              "build_before": json.loads(before_worker.with_name("build.json").read_text(encoding="utf-8")),
              "build_after": json.loads(DEFAULT_WORKER.with_name("build.json").read_text(encoding="utf-8")),
              "driver_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    for iteration in range(-args.warmups, args.repeats):
        for case in prepared:
            order = ("before", "after") if iteration % 2 == 0 else ("after", "before")
            pair = {}
            for name in order:
                try:
                    pair[name] = (bench.run_native(case, before_worker) if name == "before"
                                  else run_native(case, DEFAULT_WORKER))
                except Exception as exc:
                    report["status"] = "failed"
                    report["failure"] = {"iteration": iteration, "case": case["id"], "name": name, "error": str(exc)}
                    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                    raise
            for field in ("model_sha256", "semantic_sha256"):
                if pair["before"][field] != pair["after"][field]:
                    raise ValueError(f"{case['id']}: native parity changed")
            if iteration >= 0:
                report["trials"].append({"iteration": iteration, "case": case["id"], "order": order, **pair})
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"native control matrix {iteration + 1}/{args.repeats}", flush=True)
    report["performance"] = {}
    for name in ("before", "after"):
        samples = [t[name] for t in report["trials"]]
        report["performance"][name] = {
            "matrix_core_ms": distribution([sum(t[name]["core_ms"] for t in report["trials"]
                                                if t["iteration"] == n) for n in range(args.repeats)]),
            "case_ipc_and_client_ms": distribution([t["ipc_and_client_ms"] for t in samples]),
            "incremental_private_peak_bytes": distribution([
                t["supervisor_and_child_memory"]["incremental_private_peak_bytes"] for t in samples]),
            "child_peak_pagefile_bytes": distribution([t["memory"]["peak_pagefile_bytes"] for t in samples]),
            "child_peak_working_set_bytes": distribution([t["memory"]["peak_working_set_bytes"] for t in samples])}
    report["status"] = "complete"
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
