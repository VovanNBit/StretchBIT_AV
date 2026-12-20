"""Изолированные engine API-пробы, не расширение runtime guards."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer.native_integration import INTEGRATION_WORKER, _capture
from analyzer.native_worker import NativeWorker
from analyzer import rizin
from bench.native_artifacts import register_root, write_bytes


def facts(worker):
    model = worker.export()
    return {f["predicate"]: f["history"][-1]["claims"][0]["value"] for f in model["facts"]
            if f["predicate"] in {"semantics.signature", "semantics.refined_signature", "semantics.abi_slots",
                                  "semantics.memory_uses", "semantics.stack", "semantics.calls",
                                  "semantics.address_coverage", "semantics.flow_limitations"}
            and len(f["history"][-1]["claims"]) == 1}


def probe(build, out):
    out.mkdir(parents=True, exist_ok=False)
    root = ROOT / "reports/native"
    register_root(root)
    report = {"schema": "native-integration-independent-probe-v1", "probe_only": True,
              "scope": "Manual isolated auto-argument unlock; runtime planner guards remain active",
              "build_sha256": hashlib.sha256((build / "build.json").read_bytes()).hexdigest(), "cases": []}
    for arch in ("x64", "x86"):
        dll = build / arch / "cases.dll"
        with rizin.RizinSession(dll) as engine:
            exports = json.loads(engine.cmd("iEj"))
        for export in exports:
            name, address = export["name"], export["vaddr"]
            with rizin.RizinSession(dll) as engine, NativeWorker(INTEGRATION_WORKER) as worker:
                engine.functions()
                before = engine.decompile_result(address)
                raw, variables = _capture(engine, address, "r0")
                context = {"binary_sha256": engine.input_sha256, "fresh_baseline": True, "pdb_loaded": False,
                           "format": "pe", "language": engine.cmd("pdgss").strip(),
                           "calling_convention": engine.cmd(f"afc @ {address:#x}").strip(),
                           "afvlj_sha256": hashlib.sha256(variables).hexdigest()}
                worker.begin({"binary_sha256": engine.input_sha256, "architecture": "x86",
                              "bits": 64 if arch == "x64" else 32, "byte_order": "little"})
                worker.request("normalize", address=address, revision="r0", artifacts=raw)
                worker.analyze_semantics()
                plan = worker.plan_refinement(address, context)
                first = facts(worker)
                actions = []
                for rows in json.loads(variables).values():
                    for var in rows:
                        if var.get("arg") is True and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", var["name"]):
                            command = f"afv- {var['name']} @ {address:#x}"
                            engine.command(command)
                            actions.append(command)
                after = engine.decompile_result(address)
                second_raw, _ = _capture(engine, address, "r1")
                worker.request("normalize", address=address, revision="r1", artifacts=second_raw)
                worker.analyze_semantics(revision="r1")
                second = facts(worker)
                paths = {}
                for label, result in (("before", before), ("after", after)):
                    path = out / arch / f"{name}-{label}.c"
                    write_bytes(path, result.raw_stdout)
                    paths[label] = {"path": path.resolve().relative_to(root).as_posix(),
                                    "sha256": hashlib.sha256(result.raw_stdout).hexdigest()}
                row = {"arch": arch, "name": name, "address": address, "context": context,
                       "runtime_plan": {"status": plan["status"], "reasons": plan["reasons"]},
                       "probe_commands": actions, "code_changed": before.raw_stdout != after.raw_stdout,
                       "C": paths, "before": first, "after": second,
                       "observation_hashes": [{"locator": a["locator"], "sha256": hashlib.sha256(
                           base64.b64decode(a["raw_b64"])).hexdigest()} for a in raw + second_raw]}
                report["cases"].append(row)
                print(arch, name, plan["status"], plan["reasons"], "C_changed", row["code_changed"], flush=True)
    (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    probe(Path(sys.argv[1]), Path(sys.argv[2]))
