"""Этап5: finite type/argument accuracy из существующих engine snapshots, без benchmark."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer.native_worker import NativeWorker
from bench.native_accuracy import scalar_score
from bench.native_artifacts import read_bytes

VIEWS = ("rizin", "ghidra", "consensus", "ghidra_extended", "constraints")


def mismatch_symptom(expected, actual):
    """Классификация расхождения оценщика, не автоматический диагноз причины."""
    if expected.startswith("fnptr("):
        return "callback_signature"
    if expected.endswith("*"):
        return "aggregate_or_pointee" if "struct " in expected else "pointee_or_qualifier"
    if actual is None:
        return "unknown_scalar"
    if expected == "void" or actual == "void":
        return "void_or_return_value"
    if expected.startswith("float") or str(actual).startswith("float"):
        return "floating_class_or_carrier"
    if str(actual).lstrip("u") == expected.lstrip("u"):
        return "signedness"
    return "integer_width_or_class"


def score_views(expected_types, expected_counts, types, counts, proven_slots=None):
    scores = {}
    for view in VIEWS:
        # A wrong arity cannot justify aligning split stack words to source args.
        aligned = {key: value for key, value in types[view].items()
                   if key.endswith(":return") or counts[view].get(key.split(":")[0]) ==
                   expected_counts.get(key.split(":")[0])}
        evidence_aligned = dict(aligned)
        for key in (proven_slots or {}).get(view, ()):
            if key in types[view]:
                evidence_aligned[key] = types[view][key]
        symptoms = Counter(mismatch_symptom(want, types[view].get(key))
                           for key, want in expected_types.items() if types[view].get(key) != want)
        scores[view] = {"types": scalar_score(expected_types, types[view]),
                        "argument_counts": scalar_score(expected_counts, counts[view]),
                        "aligned_types": scalar_score(expected_types, aligned),
                        "evidence_aligned_types": scalar_score(expected_types, evidence_aligned),
                        "unexpected_known_type_slots": sum(value is not None for key, value in types[view].items()
                                                           if key not in expected_types),
                        "mismatch_symptoms": dict(symptoms)}
    return scores


def evaluate(worker_path, golden, measurement, *, trace=False):
    contracts_path = ROOT / "bench/native_cases/type_oracles.json"
    contracts = json.loads(contracts_path.read_bytes())["functions"]
    cases = json.loads(read_bytes(golden / "summary.json"))["cases"]
    expected_types = {f"{name}:return": value["return"] for name, value in contracts.items()}
    expected_counts = {name: len(v["arguments"]) for name, v in contracts.items()}
    for name, value in contracts.items():
        expected_types.update({f"{name}:arg{i}": t for i, t in enumerate(value["arguments"])})
    report = {"scope": "Finite source contracts; no source/PDB oracle input to C++ pass, no C rewriting",
              "oracle_sha256": hashlib.sha256(contracts_path.read_bytes()).hexdigest(),
              "cases": [], "generic_semantic_accuracy": None, "stage": 5}
    report["score_policy"] = {
        "types": "Historical exact declared source spelling; physical carriers are not source types",
        "aligned_types": "Same denominator; arguments unknown when engine arity disagrees with source",
        "evidence_aligned_types": "Aligned plus independently proven ABI positions; no source arity inference",
        "ghidra_extended": "Same engine data, extended representation vocabulary; not an analysis improvement",
        "mismatch_symptoms": "Scorer symptoms, NOT automatic attribution to analyzer or input engine",
    }
    with NativeWorker(worker_path) as worker:
        report["worker_build_id"] = worker.hello["build_id"]
        report["semantic_flow"] = worker.hello.get("semantic_flow")
        if not report["semantic_flow"]:
            raise ValueError("Worker has no SSA constraint pass")
        for case in cases:
            raw = read_bytes(golden / case["id"] / "model.json")
            if hashlib.sha256(raw).hexdigest() != case["model_sha256"]:
                raise ValueError("Golden model changed")
            base = json.loads(raw)
            label = json.loads(read_bytes(measurement / case["id"] / "case.json"))
            if label["binary_sha256"] != base["context"]["binary_sha256"]:
                raise ValueError("Different image labels")
            by_address = {f["address"]: f["name"] for f in label["functions"]}
            names = {e["id"]: by_address.get(e["anchor"]["address"]) for e in base["entities"]
                     if e["kind"] == "function"}
            worker.request("restore", model=base)
            result = worker.analyze_semantics(trace=trace)
            trace_data = result["flow"].pop("trace", None)
            trace_summary = None
            if trace_data is not None:
                # Show loss causes before routine unknown type slots.
                interesting = sorted(trace_data["events"], key=lambda e: (
                    0 if e["reason"] == "memory-address-unresolved" else
                    1 if "barrier" in e["reason"] or "unresolved" in e["reason"] else
                    2 if "call-memory" in e["reason"] else 3 if not e["reason"].startswith("type-") else 4))
                trace_summary = {"reasons": dict(Counter(e["reason"] for e in trace_data["events"])),
                                 "dropped_attempts": trace_data["dropped_attempts"],
                                 "examples": interesting[:4]}
            worker.request("validate")
            model = worker.export()
            for key in ("facts", "entities", "sources", "issues"):
                old = {r["id"]: r for r in base[key]}
                if {r["id"]: r for r in model[key] if r["id"] in old} != old:
                    raise ValueError("Semantic pass changed base observations")
            types = {v: {} for v in VIEWS}
            counts = {v: {} for v in types}
            proven_slots = {v: set() for v in VIEWS}
            states, utility, limitations = Counter(), Counter(), Counter()
            examples = []
            for fact in model["facts"]:
                value = fact["history"][-1]["claims"][0]["value"]
                if fact["predicate"] == "semantics.flow_limitations":
                    limitations.update(row["reason"] for row in value)
                if fact["predicate"] == "semantics.stack":
                    utility["stack_accesses"] += len(value["memory_accesses"])
                    utility["stack_constant_accesses"] += sum(
                        row["offset"] is not None for row in value["memory_accesses"])
                    utility["stack_direct_accesses"] += sum(
                        row.get("direct_observation", True) for row in value["memory_accesses"])
                    utility["stack_summary_accesses"] += sum(
                        not row.get("direct_observation", True) for row in value["memory_accesses"])
                    utility["stack_overlap_pairs"] += len(value["overlapping_regions"])
                    utility["stack_regions_with_size"] += sum(s["size_bytes"] is not None for s in value["slots"])
                if fact["predicate"] == "semantics.memory_uses":
                    utility["parameter_memory_uses"] += len(value)
                    utility["parameter_memory_constant_offsets"] += sum(row["offset"] is not None for row in value)
                    utility["parameter_direct_memory_uses"] += sum(row.get("direct_observation", True) for row in value)
                    utility["parameter_summary_memory_uses"] += sum(
                        not row.get("direct_observation", True) for row in value)
                if fact["predicate"] == "semantics.address_coverage":
                    for key, count in value.items():
                        utility["address_" + key] += count
                if fact["predicate"] == "semantics.refined_signature":
                    name = names[fact["subject"]]
                    data = value
                    counts["constraints"][name] = data["argument_count"]
                    types["constraints"][f"{name}:return"] = data["return_type"]["value"]
                    extended = data["ghidra_extended"]
                    counts["ghidra_extended"][name] = extended["argument_count"]
                    types["ghidra_extended"][f"{name}:return"] = extended["return_type"]
                    for arg in extended["arguments"]:
                        types["ghidra_extended"][f"{name}:arg{arg['index']}"] = arg["type"]
                    slots = [(f"{name}:return", data["return_type"])]
                    for n, arg in enumerate(data["arguments"]):
                        types["constraints"][f"{name}:arg{n}"] = arg["value"]
                        if arg.get("binding") == "windows-x64-abi-slot":
                            proven_slots["constraints"].add(f"{name}:arg{n}")
                        slots.append((f"{name}:arg{n}", arg))
                    for key, slot in slots:
                        states[slot["state"]] += 1
                        if slot["value"] is not None and slot["rejected_candidates"]:
                            utility["typed_slots_with_rejected_candidates"] += 1
                        expected = expected_types.get(key)
                        if expected is not None and slot.get("binding") == "windows-x64-abi-slot":
                            utility["abi_slot_source_correct" if slot["value"] == expected
                                    else "abi_slot_source_incorrect"] += 1
                        if expected is not None and slot.get("interprocedural_effect"):
                            if slot["value"] == expected and slot.get("local_value") != expected:
                                utility["interprocedural_source_correct_gained"] += 1
                            if slot.get("local_value") == expected and slot["value"] != expected:
                                utility["interprocedural_source_correct_lost"] += 1
                        if expected is not None and slot["value"] != expected and len(examples) < 6:
                            examples.append({"slot": key, "expected": expected, "actual": slot["value"],
                                             "state": slot["state"], "carrier_bytes": slot["widths"],
                                             "symptom": mismatch_symptom(expected, slot["value"])})
                    continue
                if fact["predicate"] != "semantics.signature":
                    continue
                name = names[fact["subject"]]
                value = fact["history"][-1]["claims"][0]["value"]
                for view in ("rizin", "ghidra", "consensus"):
                    data = value[view]
                    counts[view][name] = (data["argument_count"]["value"] if view == "consensus"
                                          else data["argument_count"])
                    types[view][f"{name}:return"] = (data["return_type"]["value"] if view == "consensus"
                                                   else data["return_type"])
                    for n, arg in enumerate(data["arguments"]):
                        index = n if view == "consensus" else arg["index"]
                        types[view][f"{name}:arg{index}"] = arg["value"] if view == "consensus" else arg["type"]
            report["cases"].append({"id": case["id"], "input_model_sha256": case["model_sha256"],
                "base_unchanged": True, "pass": result,
                "views": score_views(expected_types, expected_counts, types, counts, proven_slots),
                "states": dict(states), "utility": dict(utility), "limitations": dict(limitations),
                "examples": examples, "trace": trace_summary})
    report["totals"] = {}
    for view in VIEWS:
        report["totals"][view] = {metric: {k: sum(c["views"][view][metric][k] for c in report["cases"])
            for k in ("expected", "correct", "incorrect", "unknown")}
            for metric in ("types", "argument_counts", "aligned_types", "evidence_aligned_types")}
    report["by_architecture"] = {}
    for arch in ("x86", "x64"):
        cases = [c for c in report["cases"] if c["id"].startswith(arch + "-")]
        report["by_architecture"][arch] = {view: {metric: {
            k: sum(c["views"][view][metric][k] for c in cases) for k in ("expected", "correct", "incorrect", "unknown")
        } for metric in ("types", "argument_counts", "aligned_types", "evidence_aligned_types")} for view in VIEWS}
    for key in ("utility", "limitations", "states"):
        merged = Counter()
        for case in report["cases"]:
            merged.update(case[key])
        report[key] = dict(merged)
    report["interprocedural_effect"] = {key: sum(c["pass"]["flow"][key] for c in report["cases"])
                                       for key in ("interprocedural_changed_slots", "interprocedural_gained_types",
                                                    "interprocedural_lost_types")}
    report["unexpected_known_type_slots"] = {
        view: sum(c["views"][view]["unexpected_known_type_slots"] for c in report["cases"]) for view in VIEWS}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--golden", type=Path, default=ROOT / "reports/native/stage3-20261211/baseline-model-final")
    parser.add_argument("--measurement", type=Path, default=ROOT / "reports/native/stage12-20261210/baseline-final")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--trace", action="store_true", help="bounded diagnostics; save only reason counts/examples")
    args = parser.parse_args()
    if args.out.exists():
        parser.error("Use a new report path")
    result = evaluate(args.worker, args.golden, args.measurement, trace=args.trace)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["totals"]))


if __name__ == "__main__":
    main()
