"""Один проход независимой группы и три прежних FP-регрессии, без model dumps."""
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
from analyzer.native_profile import sha256_file
from bench.native_artifacts import read_bytes, write_bytes


def evaluate(build, out):
    out.mkdir(parents=True, exist_ok=False)
    root = ROOT / "reports/native"
    report = {"schema": "native-integration-independent-evaluation-v1", "stage": 6,
              "scope": "13 new functions, x64/x86 O1; three previous weighted_value regressions",
              "worker_sha256": sha256_file(INTEGRATION_WORKER),
              "source_sha256": sha256_file(ROOT / "bench/native_cases/integration_independent.c"),
              "source_equivalence_proven": False, "cases": []}

    def store(path, raw):
        write_bytes(path, raw)
        assert read_bytes(path) == raw
        return {"path": path.resolve().relative_to(root).as_posix(), "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw)}

    cases = []
    for arch in ("x64", "x86"):
        dll = build / arch / "cases.dll"
        with rizin.RizinSession(dll) as engine:
            exports = json.loads(engine.cmd("iEj"))
        cases.extend((arch, dll, e["name"], e["vaddr"]) for e in exports)
    old = json.loads((ROOT / "reports/native/engine-integration/initial-r1/summary.json").read_bytes())
    for row in old["cases"]:
        if row["applied"]:
            cases.append((row["variant"], (ROOT / "reports/native/stage12-20261210/build") /
                          row["variant"] / "corpus.dll", row["function"], row["address"]))
    for variant, dll, name, address in cases:
        result = decompile_experimental(dll, address)
        row = {"variant": variant, "name": name, "address": address, "binary_sha256": sha256_file(dll),
               "applied": result.applied, "plan": result.plan, "verification": result.verification,
               "commands": result.commands, "before_warnings": result.baseline.warnings,
               "after_warnings": result.result.warnings,
               "baseline_code": store(out / variant / f"{name}-baseline.c", result.baseline.raw_stdout),
               "candidate_code": store(out / variant / f"{name}-candidate.c", result.candidate.raw_stdout)
               if result.candidate else None,
               "result_code": store(out / variant / f"{name}-result.c", result.result.raw_stdout),
               "diagnostics": store(out / variant / f"{name}-diagnostics.txt", result.diagnostics.encode())}
        if result.commands:
            row["observations"] = []
            for obs in result.observations:
                data = {k: v for k, v in obs.items() if k != "raw_b64"}
                data["artifact"] = store(out / variant / name / obs["locator"], base64.b64decode(obs["raw_b64"]))
                row["observations"].append(data)
        report["cases"].append(row)
        print(variant, name, result.applied, result.plan.get("reasons"), result.verification.get("reason"), flush=True)
    report["totals"] = {"functions": len(cases), "applied": sum(c["applied"] for c in report["cases"]),
                        "abstained": sum(c["plan"].get("status") == "abstain" for c in report["cases"]),
                        "rejected": sum(c["plan"].get("status") == "candidate" and not c["applied"]
                                        for c in report["cases"]),
                        "reasons": dict(Counter(r for c in report["cases"] for r in c["plan"].get("reasons", [])))}
    (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["totals"], indent=2))


if __name__ == "__main__":
    evaluate(Path(sys.argv[1]), Path(sys.argv[2]))
