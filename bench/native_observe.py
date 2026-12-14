"""Offline observation of the existing benchmark transcript. Never opens Rizin."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re

from analyzer.native_model import ImageContext, ObservationModel
from analyzer.native_normalize import Artifact, integer, normalize_function
from bench.native_artifacts import exists, read_bytes, register_root, sha256_file
from bench.native_build import inside, load_json, save_json

RECORD = re.compile(r"^(afij|afbj|afvlj|afsj|afxj|pdgj|pdgx|aoj)(?: \d+)? @ (0x[0-9a-fA-F]+|\d+)$")


def observe_case(directory: Path, out: Path, *, producer: str, previous: Path | None = None) -> dict:
    case = load_json(directory / "case.json")
    arch, bits = ("x86", 64) if case["arch"] == "x64" else (
        ("x86", 32) if case["arch"] == "x86" else (case["arch"], None))
    context = ImageContext(case["binary_sha256"], arch, bits, "little" if arch == "x86" else None)
    if previous:
        old = load_json(previous / "observation.json")
        try:
            previous_digest = sha256_file(previous / "model.json")
        except ValueError as exc:
            raise ValueError("Previous model hash changed") from exc
        if previous_digest != old["model_sha256"]:
            raise ValueError("Previous model hash changed")
        model = ObservationModel.from_dict(load_json(previous / "model.json"))
    else:
        model = ObservationModel(context)
    revision = "r" + str(len(model.revisions))
    records = []
    for record in case["commands"]:
        match = RECORD.fullmatch(record["command"])
        if match is None:
            continue
        path = inside(directory, record["stdout"])
        complete = record.get("status") == "complete" and not record.get("partial", False)
        if exists(path):
            raw = read_bytes(path, maximum=16 * 1024 * 1024)
            if record.get("sha256") and sha256_file(path) != record["sha256"]:
                raise ValueError(f"Transcript hash changed: {path}")
        else:
            raw, complete = b"", False
        records.append((match[1], int(match[2], 0), Artifact(
            match[1], record["command"], raw, locator=record["stdout"], complete=complete, producer=producer)))
    assigned = set()
    for function in sorted(case["functions"], key=lambda f: (f["address"] is None, f["address"] or 0)):
        if function["address"] is None:
            continue
        address = function["address"]
        artifacts = [a for channel, addr, a in records if addr == address and channel != "aoj"]
        starts = {address}
        for artifact in artifacts:
            if artifact.channel == "afbj" and artifact.complete:
                try:
                    blocks = json.loads(artifact.raw)
                    starts.update(integer(block.get("addr")) for block in blocks if isinstance(block, dict))
                except (ValueError, TypeError):
                    continue  # the importer will record the malformed artifact, not invent blocks
        for index, (channel, addr, artifact) in enumerate(records):
            if channel == "aoj" and addr in starts:
                artifacts.append(artifact)
                assigned.add(index)
        normalize_function(context, address, artifacts, model=model, revision=revision)
    out.mkdir(parents=True, exist_ok=False)
    register_root(out)
    model.validate()
    data = model.to_dict()
    save_json(out / "model.json", data)
    semantic = model.semantic_dict(revision)
    counts = Counter(e["kind"] for e in semantic["entities"])
    issues = [i for i in data["issues"] if i["revision"] == revision]
    unknown_claims = sum(
        c["confidence"] == "unknown" for f in semantic["facts"] for c in f["claims"])
    report = {
        "id": case["id"], "revision": revision, "schema": data["schema"],
        "semantic_sha256": model.semantic_digest(revision), "binary_sha256": case["binary_sha256"],
        "model_sha256": sha256_file(out / "model.json"),
        "functions": counts["function"], "entities": dict(sorted(counts.items())),
        "facts": len(semantic["facts"]), "unknown_claims": unknown_claims,
        "issues_by_kind": dict(sorted(Counter(i["kind"] for i in issues).items())),
        "issues_by_code": dict(sorted(Counter(i["code"] for i in issues).items())),
        "unassigned_aoj_artifacts": sum(channel == "aoj" and idx not in assigned
                                       for idx, (channel, _, _) in enumerate(records)),
        "history": dict(Counter(v["change"] for f in data["facts"] for v in f["history"]
                                if v["revision"] == revision)),
        "metric_readiness": {
            "type_claims": sum(f["predicate"] in ("type", "description") for f in semantic["facts"]),
            "cfg_edges": counts["edge"], "instruction_samples": counts["instruction"],
            "type_accuracy": None, "cfg_accuracy": None, "boundary_accuracy": None,
        },
    }
    save_json(out / "observation.json", report)
    return report


def observe_suite(measurement: Path, out: Path, *, previous: Path | None = None, progress=None) -> dict:
    source = load_json(measurement / "summary.json")
    if source.get("kind") != "native-measurement" or source.get("schema_version") != 1:
        raise ValueError("Not a native measurement transcript")
    if previous:
        old = load_json(previous / "summary.json")
        if old.get("kind") != "native-observation" or old["build_id"] != source["build_id"]:
            raise ValueError("Previous observation belongs to a different build")
    out.mkdir(parents=True, exist_ok=False)
    register_root(out)
    root = Path(__file__).resolve().parent.parent
    files = ("analyzer/native_model.py", "analyzer/native_normalize.py", "analyzer/native_pcode.py",
             "analyzer/native_correlate.py", "bench/native_observe.py", "analyzer/native_profile.py")
    implementation = {}
    for relative in files:
        target = out / "implementation" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((root / relative).read_bytes())
        implementation[relative] = sha256_file(target)
    report = {
        "schema_version": 1, "kind": "native-observation", "stage": 3,
        "build_id": source["build_id"], "measurement_id": source["measurement_id"],
        "mode": "offline-observe", "engine_commands_added": 0, "cases": [],
        "implementation": implementation,
    }
    producer = source["environment"]["rizin_version"] + ":" + source["environment"]["engine"]["sha256"]
    for case in source["cases"]:
        if progress:
            progress(case["id"])
        result = observe_case(inside(measurement, case["id"]), inside(out, case["id"]), producer=producer,
                              previous=inside(previous, case["id"]) if previous else None)
        report["cases"].append(result)
        save_json(out / "summary.json", report)
    report["functions"] = sum(c["functions"] for c in report["cases"])
    report["semantic_equivalence"] = None
    save_json(out / "summary.json", report)
    return report


def compare_observations(before: Path, after: Path) -> dict:
    left, right = load_json(before / "summary.json"), load_json(after / "summary.json")
    if left.get("kind") != "native-observation" or right.get("kind") != "native-observation":
        raise ValueError("Not observation reports")
    old, new = {c["id"]: c for c in left["cases"]}, {c["id"]: c for c in right["cases"]}
    if left["build_id"] != right["build_id"] or old.keys() != new.keys():
        raise ValueError("Cannot compare unpaired observation matrices")
    changed = [key for key in old if old[key]["semantic_sha256"] != new[key]["semantic_sha256"]]
    return {"schema_version": 1, "kind": "native-observation-comparison",
            "cases": len(old), "functions": sum(c["functions"] for c in new.values()),
            "changed_models": changed, "same_normalized_facts": not changed,
            "semantic_accuracy": None}
