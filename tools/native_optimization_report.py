"""Сравнить сохранённые серии до/после; формула gate не использует absolute WS."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import statistics


def compare(before: dict, after: dict) -> dict:
    if before["status"] != "complete" or after["status"] != "complete":
        raise ValueError("Нужны завершённые серии")
    bench = "bench/native_cpp.py"
    if before["implementation"][bench] != after["implementation"][bench]:
        raise ValueError("Изменилась методика benchmark")
    for name in ("analyzer/native_model.py", "analyzer/native_normalize.py", "analyzer/native_pcode.py",
                 "analyzer/native_correlate.py", "analyzer/rizin.py", "analyzer/native_profile.py"):
        if before["implementation"][name] != after["implementation"][name]:
            raise ValueError(f"Изменён эталон/baseline: {name}")
    if (before["repeats"], before["warmups"], before["functions"], before["facts"]) != (
            after["repeats"], after["warmups"], after["functions"], after["facts"]):
        raise ValueError("Различается объём измерений")
    memory = "incremental_private_peak_bytes"
    measured = after["performance"]
    ratio = measured["cpp"][memory]["median"] / measured["python"][memory]["median"]
    result = {"method_unchanged": True, "gate_metric": memory, "gate_max_ratio": 1.10,
              "gate_ratio_after": ratio, "gate_passed": ratio <= 1.10,
              "after_all_parity_checks": all(all(c["comparisons"].values()) for c in after["cases"]),
              "before": {}, "after": {}}
    for key, series in (("before", before), ("after", after)):
        perf = series["performance"]
        result[key] = {"performance": perf, "trials": len(series["trials"]),
                       "core_matrix_speedup": (perf["python"]["matrix_core_ms"]["median"] /
                                               perf["cpp"]["matrix_core_ms"]["median"]),
                       "incremental_private_regression_pct": (
                           perf["cpp"][memory]["median"] / perf["python"][memory]["median"] - 1) * 100,
                       "ipc_and_client_case_median_ms": statistics.median(
                           t["cpp"]["ipc_and_client_ms"] for t in series["trials"]),
                       "ipc": {size: value["round_trip_ms"] for size, value in series["ipc"].items()}}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out уже существует")
    result = compare(json.loads(args.before.read_text(encoding="utf-8")),
                     json.loads(args.after.read_text(encoding="utf-8")))
    result["source_reports"] = {name: {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                                for name, path in (("before", args.before), ("after", args.after))}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("memory gate:", result["gate_passed"], "ratio:", result["gate_ratio_after"])


if __name__ == "__main__":
    main()
