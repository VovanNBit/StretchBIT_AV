"""Один finite corpus проход этапа6; source oracle только у оценщика, не у planner."""
import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer import rizin
from analyzer.native_integration import INTEGRATION_WORKER, decompile_experimental
from analyzer.native_profile import BASELINE, sha256_file
from bench.native_accuracy import scalar_score
from bench.native_artifacts import read_bytes, register_root, write_bytes


def score(contracts, rows, key):
    expected_types, actual_types, expected_counts, counts = {}, {}, {}, {}
    for row in rows:
        name, signature = row["function"], row[key] or {}
        contract = contracts[name]
        label = f"{row['variant']}:{name}"
        expected_types[label + ":return"] = contract["return"]
        expected_types.update({f"{label}:arg{n}": t for n, t in enumerate(contract["arguments"])})
        actual_types[label + ":return"] = signature.get("return_type")
        for arg in signature.get("arguments", []):
            actual_types[f"{label}:arg{arg['index']}"] = arg.get("type")
        expected_counts[label] = len(contract["arguments"])
        counts[label] = signature.get("argument_count")
    return {"types": scalar_score(expected_types, actual_types),
            "argument_counts": scalar_score(expected_counts, counts)}


def evaluate(out, worker_path):
    out.mkdir(parents=True, exist_ok=False)
    root = ROOT / "reports/native"
    register_root(root)
    build = ROOT / "reports/native/stage12-20261210/build"
    manifest = json.loads(read_bytes(build / "build.json"))
    oracle_path = ROOT / "bench/native_cases/type_oracles.json"
    contracts = json.loads(oracle_path.read_bytes())["functions"]
    worker_manifest = json.loads((worker_path.parent / "build.json").read_bytes())
    report = {"schema": "native-engine-integration-evaluation-v1", "stage": 6, "status": "experimental",
              "date": "2026-12-13", "baseline": BASELINE.manifest(),
              "scope": ("all 72 exported function/variant pairs, x86/x64 Od/O1/O2, no PDB; "
                        "one fresh session per function"),
              "source_equivalence_proven": False, "generic_accuracy": None, "repeats": 1,
              "oracle_sha256": sha256_file(oracle_path), "build_manifest_sha256": sha256_file(build / "build.json"),
              "worker_sha256": sha256_file(worker_path), "worker_build_id": worker_manifest["build_id"],
              "engine_files": {p.name: sha256_file(p) for p in (rizin.RIZIN,
                  rizin.RIZIN_DIR / "lib/rizin/plugins/core_ghidra.dll",
                  rizin.SLEIGH / "x86-64-win.cspec", rizin.SLEIGH / "x86-64.sla") if p.is_file()},
              "cases": []}

    def store(path, raw):
        write_bytes(path, raw)
        assert read_bytes(path) == raw
        return {"path": path.resolve().relative_to(root).as_posix(), "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw)}

    for variant in manifest["variants"]:
        dll = build / variant["artifacts"]["corpus.dll"]["path"]
        assert sha256_file(dll) == variant["artifacts"]["corpus.dll"]["sha256"]
        with rizin.RizinSession(dll) as session:
            functions = session.functions()
            exports = json.loads(session.cmd("iEj"))
        for name in contracts:
            matches = [f for f in exports if f["name"] == name]
            if len(matches) != 1 or matches[0]["vaddr"] not in {f["addr"] for f in functions}:
                raise ValueError(f"Missing/ambiguous exported function {name}")
            address = matches[0]["vaddr"]
            result = decompile_experimental(dll, address, worker_path=worker_path)
            before = result.plan.get("engine_signature_before")
            after = result.verification.get("engine_signature_after") if result.applied else before
            row = {"variant": variant["id"], "function": name, "address": address,
                   "binary_sha256": variant["artifacts"]["corpus.dll"]["sha256"],
                   "applied": result.applied, "plan_status": result.plan.get("status"),
                   "reasons": result.plan.get("reasons", []), "verification": result.verification,
                   "commands": result.commands, "before": before, "after": after,
                   "baseline_warnings": result.baseline.warnings, "result_warnings": result.result.warnings,
                   "baseline_code": store(out / variant["id"] / f"{name}-baseline.c", result.baseline.raw_stdout),
                   "result_code": store(out / variant["id"] / f"{name}-result.c", result.result.raw_stdout),
                   "diagnostics": store(out / variant["id"] / f"{name}-diagnostics.txt",
                                        result.diagnostics.encode())}
            if result.commands:
                row["plan"] = result.plan
                row["observations"] = []
                for obs in result.observations:
                    item = {k: v for k, v in obs.items() if k != "raw_b64"}
                    item["artifact"] = store(out / variant["id"] / name / obs["locator"],
                                             base64.b64decode(obs["raw_b64"]))
                    row["observations"].append(item)
            report["cases"].append(row)
        print(f"{variant['id']}: 12 functions complete", flush=True)
    rows = report["cases"]
    report["totals"] = {"functions": len(rows), "applied": sum(r["applied"] for r in rows),
                        "abstained": sum(r["plan_status"] == "abstain" for r in rows),
                        "failed_or_rejected": sum(r["plan_status"] != "abstain" and not r["applied"] for r in rows),
                        "ssa_fp_bindings_verified": sum(len(r["verification"].get("checks", []))
                                                       for r in rows if r["applied"]),
                        "c_changed": sum(r["baseline_code"]["sha256"] != r["result_code"]["sha256"] for r in rows),
                        "reasons": dict(Counter(reason for r in rows for reason in r["reasons"])),
                        "before": score(contracts, rows, "before"), "after": score(contracts, rows, "after")}
    payload = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
    (out / "summary.json").write_bytes(payload)
    print(json.dumps(report["totals"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--worker", type=Path, default=INTEGRATION_WORKER)
    args = parser.parse_args()
    evaluate(args.out, args.worker)
