"""Paired offline Python/C++23 replay. This module never executes analyzed images."""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict
from datetime import UTC, datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import threading
import time

import psutil

from analyzer.native_model import ImageContext, ObservationModel, canonical
from analyzer.native_normalize import Artifact, normalize_function
from analyzer.native_profile import fingerprint_tree
from analyzer.native_worker import DEFAULT_WORKER, NativeWorker, artifact_envelope
from bench.native_artifacts import compact, read_bytes, register_root, write_bytes

ROOT = Path(__file__).resolve().parent.parent
RECORD = re.compile(r"^(afij|afbj|afvlj|afsj|afxj|pdgj|pdgx|aoj)(?: \d+)? @ (0x[0-9a-fA-F]+|\d+)$")


def _read(root: Path, relative: str, *, maximum=16 * 1024**2) -> bytes:
    rel = Path(relative)
    if rel.anchor or ".." in rel.parts or not relative or ":" in relative:
        raise ValueError(f"Unsafe transcript path: {relative}")
    path = (root / rel).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"Invalid/oversized transcript file: {relative}")
    raw = read_bytes(path, maximum=maximum)
    if len(raw) > maximum:
        raise ValueError(f"Transcript grew while reading: {relative}")
    return raw


def _json(root: Path, relative: str):
    return json.loads(_read(root, relative))


def prepare_case(root: Path, case_id: str, producer: str) -> dict:
    if not re.fullmatch(r"[a-zA-Z0-9-]+", case_id):
        raise ValueError("Invalid case identity")
    directory = root / case_id
    data = _json(directory, "case.json")
    arch = data["arch"]
    context = ImageContext(data["binary_sha256"], "x86" if arch in ("x86", "x64") else arch,
                           64 if arch == "x64" else 32 if arch == "x86" else None,
                           "little" if arch in ("x86", "x64") else None)
    records = []
    for row in data["commands"]:
        match = RECORD.fullmatch(row["command"])
        if not match:
            continue
        raw = _read(directory, row["stdout"])
        if row.get("sha256") and hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError(f"Changed transcript hash: {row['stdout']}")
        artifact = Artifact(match[1], row["command"], raw, row["stdout"],
                            row.get("status") == "complete" and not row.get("partial", False), producer)
        records.append((match[1], int(match[2], 0), artifact))
    functions, assigned = [], set()
    for function in sorted(data["functions"], key=lambda f: (f["address"] is None, f["address"] or 0)):
        if function["address"] is None:
            continue
        address = function["address"]
        artifacts = [a for channel, addr, a in records if addr == address and channel != "aoj"]
        starts = {address}
        for a in artifacts:
            if a.channel == "afbj" and a.complete:
                try:
                    blocks = json.loads(a.raw)
                    starts.update(block.get("addr") for block in blocks if isinstance(block, dict))
                except (ValueError, TypeError):
                    pass  # both importers record invalid artifacts, not invented blocks
        for index, (channel, addr, a) in enumerate(records):
            if channel == "aoj" and addr in starts:
                artifacts.append(a)
                assigned.add(index)
        functions.append({"address": address, "artifacts": [artifact_envelope(a) for a in artifacts]})
    return {"id": case_id, "context": asdict(context), "functions": functions,
            "unassigned_aoj": sum(c == "aoj" and n not in assigned for n, (c, _, _) in enumerate(records))}


def _artifacts(function):
    return [Artifact(a["channel"], a["command"], base64.b64decode(a["raw_b64"], validate=True),
                     a["locator"], a["complete"], a["producer"]) for a in function["artifacts"]]


def _save(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")


class _MemorySampler:
    """Approximate simultaneous parent+child commit; individual child peaks are recorded separately."""
    def __init__(self, child_pid):
        self.parent = psutil.Process()
        self.child = psutil.Process(child_pid)
        self.baseline = self.parent.memory_info().private
        self.samples = []
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._sample, daemon=True)
        self.thread.start()

    def _sample(self):
        while True:
            try:
                parent = self.parent.memory_info()
                child = self.child.memory_info()
                self.samples.append((parent.private, child.private))
            except psutil.NoSuchProcess:
                break
            if self.stop_event.wait(0.005):
                break

    def finish(self):
        self.stop_event.set()
        self.thread.join(2)
        totals = [p + c for p, c in self.samples]
        parent = [p for p, _ in self.samples]
        return {"interval_ms": 5, "samples": len(totals), "parent_baseline_commit_bytes": self.baseline,
                "aggregate_private_peak_bytes": max(totals, default=0),
                "incremental_private_peak_bytes": max(0, max(totals, default=0) - self.baseline),
                "parent_private_peak_bytes": max(parent, default=0)}


def reference(prepared: dict, out: Path | None, *, history=False) -> dict:
    phases = {}
    started = time.perf_counter()
    model = ObservationModel(ImageContext(**prepared["context"]))
    for function in prepared["functions"]:
        normalize_function(model.context, function["address"], _artifacts(function), model=model)
    phases["normalize_ms"] = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    model.validate()
    phases["validate_ms"] = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    data = model.to_dict()
    phases["model_projection_ms"] = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    raw = canonical(data).encode()
    digest = hashlib.sha256(raw).hexdigest()
    phases["model_serialize_hash_ms"] = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    semantic = model.semantic_dict()
    semantic_hash = hashlib.sha256(canonical(semantic).encode()).hexdigest()
    phases["semantic_projection_serialize_hash_ms"] = (time.perf_counter() - started) * 1000
    report = {"implementation": "independent-python", "phases": phases,
              "core_ms": sum(phases.values()), "model_sha256": digest, "semantic_sha256": semantic_hash,
              "facts": len(data["facts"]), "functions": len(prepared["functions"])}
    if out:
        out.mkdir(parents=True, exist_ok=False)
        write_bytes(out / "model.json", raw)
        write_bytes(out / "semantic.json", canonical(semantic).encode())
    if history:
        for function in prepared["functions"]:
            normalize_function(model.context, function["address"], _artifacts(function), model=model, revision="r1")
        model.validate()
        history_data = model.to_dict()
        report["history_model_sha256"] = hashlib.sha256(canonical(history_data).encode()).hexdigest()
        report["history_semantic_sha256"] = model.semantic_digest("r1")
        if out:
            write_bytes(out / "history-model.json", canonical(history_data).encode())
    memory = psutil.Process().memory_info()
    report["memory"] = {"peak_working_set_bytes": memory.peak_wset,
                        "private_commit_bytes": memory.private,
                        "peak_pagefile_bytes": memory.peak_pagefile}
    if out:
        _save(out / "metrics.json", report)
    return report


def run_reference(path: Path, out: Path | None = None, *, history=False):
    command = [sys.executable, "-X", "utf8", "-m", "bench.native_cpp", "--reference", str(path)]
    if out:
        command += ["--reference-out", str(out)]
    if history:
        command += ["--history"]
    started = time.perf_counter()
    process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sampler = _MemorySampler(process.pid)
    try:
        stdout, stderr = process.communicate(timeout=120)
    except BaseException:
        process.kill()
        process.communicate()
        raise
    finally:
        memory = sampler.finish()
    if process.returncode:
        raise RuntimeError(stderr.decode("utf-8", "replace"))
    report = json.loads(stdout)
    report["supervisor_and_child_memory"] = memory
    report["process_wall_ms"] = (time.perf_counter() - started) * 1000
    return report


def run_native(prepared: dict, executable: Path, out: Path | None = None, *, history=False):
    started = time.perf_counter()
    worker = NativeWorker(executable)
    startup_ms = (time.perf_counter() - started) * 1000
    commands = []
    sampler = _MemorySampler(worker.pid)

    def record(operation, **data):
        result = worker.request(operation, **data)
        commands.append({"operation": operation, **worker.last_metrics})
        return result

    try:
        record("begin", context=prepared["context"])
        for function in prepared["functions"]:
            record("normalize", address=function["address"], artifacts=function["artifacts"], revision="r0")
        record("validate")
        data = record("export")
        semantic = record("semantic", revision="r0")
        report = {"implementation": "cpp23", "startup_ms": startup_ms, "commands": commands,
                  "functions": len(prepared["functions"]), "facts": len(data["facts"]),
                  "model_sha256": hashlib.sha256(canonical(data).encode()).hexdigest(),
                  "semantic_sha256": hashlib.sha256(canonical(semantic).encode()).hexdigest()}
        # Core timings exclude transport, Python result decoding and disk. Every trial does all projections.
        report["core_ms"] = sum(c.get("compute_ms", 0) + c.get("serialize_ms", 0) for c in commands)
        report["ipc_and_client_ms"] = sum(c["round_trip_ms"] - c.get("compute_ms", 0) -
                                        c.get("serialize_ms", 0) for c in commands)
        if out:
            out.mkdir(parents=True, exist_ok=False)
            write_bytes(out / "model.json", canonical(data).encode())
            write_bytes(out / "semantic.json", canonical(semantic).encode())
        if history:
            for function in prepared["functions"]:
                record("normalize", address=function["address"], artifacts=function["artifacts"], revision="r1")
            record("validate")
            history_data = record("export")
            report["history_model_sha256"] = hashlib.sha256(canonical(history_data).encode()).hexdigest()
            report["history_semantic_sha256"] = hashlib.sha256(canonical(
                record("semantic", revision="r1")).encode()).hexdigest()
            if out:
                write_bytes(out / "history-model.json", canonical(history_data).encode())
        report["memory"] = {**worker.request("memory"), **worker.memory()}
        report["supervisor_and_child_memory"] = sampler.finish()
        if out:
            _save(out / "metrics.json", report)
        return report
    finally:
        sampler.finish()
        worker.close()


def distribution(values):
    ordered = sorted(values)
    return {"median": statistics.median(values), "p95": ordered[math.ceil(len(values) * 0.95) - 1],
            "min": ordered[0], "max": ordered[-1]}


def compare_suite(measurement: Path, out: Path, *, executable=DEFAULT_WORKER, repeats=5, warmups=3,
                  golden: Path | None = None) -> dict:
    if not 1 <= repeats <= 100 or not 0 <= warmups <= 10:
        raise ValueError("Invalid benchmark repetition count")
    source = _json(measurement, "summary.json")
    if source.get("kind") != "native-measurement" or source.get("schema_version") != 1:
        raise ValueError("Not a native measurement")
    producer = source["environment"]["rizin_version"] + ":" + source["environment"]["engine"]["sha256"]
    out.mkdir(parents=True, exist_ok=False)
    register_root(out)
    report = {"kind": "native-cpp-replay-comparison", "schema_version": 1, "standard": "C++23",
              "status": "running", "build_id": source["build_id"], "measurement_id": source["measurement_id"],
              "repeats": repeats, "warmups": warmups, "cases": [], "trials": [], "ipc": {},
              "semantic_accuracy": None, "created_utc": datetime.now(UTC).isoformat(),
              "environment": {"python": sys.version, "platform": platform.platform(),
                              "processor": platform.processor(), "ram_bytes": psutil.virtual_memory().total,
                              "cpu_count": os.cpu_count(), "cache_policy": "fresh processes; OS cache not flushed",
                              "power_plan": "not collected", "worker_build": json.loads(
                                  executable.with_name("build.json").read_text(encoding="utf-8"))}}
    worker_build = report["environment"]["worker_build"]
    for name, expected in worker_build["sources"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Worker source changed after build: {name}")
    baseline_checks = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() ==
        source["environment"]["implementation"][name]
        for name in ("analyzer/rizin.py", "analyzer/native_profile.py")}
    baseline_checks["engine_bundle"] = (fingerprint_tree(ROOT / "tools/bin/rizin")["sha256"] ==
                                        source["environment"]["engine"]["sha256"])
    report["baseline_checks"] = baseline_checks
    report["baseline_modified"] = not all(baseline_checks.values())
    if report["baseline_modified"]:
        raise ValueError("Accepted baseline modules or engine bundle changed")
    files = ("analyzer/native_model.py", "analyzer/native_normalize.py", "analyzer/native_pcode.py",
             "analyzer/native_correlate.py", "analyzer/native_worker.py", "bench/native_cpp.py",
             "tools/native_worker_bench.py", "analyzer/rizin.py", "analyzer/native_profile.py")
    report["implementation"] = {}
    for name in files:
        raw = (ROOT / name).read_bytes()
        target = out / "implementation" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        report["implementation"][name] = hashlib.sha256(raw).hexdigest()
    prepared = []
    for entry in source["cases"]:
        case = prepare_case(measurement, entry["id"], producer)
        path = out / "input" / (case["id"] + ".json")
        _save(path, case)
        prepared.append((case, path))
        py = run_reference(path, out / "parity" / case["id"] / "python", history=True)
        cpp = run_native(case, executable, out / "parity" / case["id"] / "cpp", history=True)
        comparisons = {key: py[key] == cpp[key] for key in
                       ("model_sha256", "semantic_sha256", "history_model_sha256", "history_semantic_sha256")}
        if golden:
            expected = _json(golden / case["id"], "model.json")
            expected_hash = hashlib.sha256(canonical(expected).encode()).hexdigest()
            comparisons["stage3_full_model"] = cpp["model_sha256"] == expected_hash
        report["cases"].append({"id": case["id"], "functions": cpp["functions"], "facts": cpp["facts"],
                                "comparisons": comparisons, "unassigned_aoj": case["unassigned_aoj"]})
        _save(out / "summary.json", report)
        print(case["id"], comparisons, flush=True)
        if not all(comparisons.values()):
            report["status"] = "parity-failed"
            _save(out / "summary.json", report)
            return report
    for iteration in range(-warmups, repeats):
        for case, path in prepared:
            order = ("python", "cpp") if iteration % 2 == 0 else ("cpp", "python")
            pair = {}
            for implementation in order:
                try:
                    pair[implementation] = (run_reference(path) if implementation == "python"
                                            else run_native(case, executable))
                except Exception as exc:
                    report["status"] = "failed"
                    report["failed_trial"] = {"iteration": iteration, "case": case["id"],
                                              "implementation": implementation, "error": str(exc)}
                    _save(out / "summary.json", report)
                    raise
            if pair["python"]["model_sha256"] != pair["cpp"]["model_sha256"]:
                raise ValueError("Parity changed during performance trial")
            if iteration >= 0:
                report["trials"].append({"iteration": iteration, "case": case["id"], "order": order, **pair})
        _save(out / "summary.json", report)
        print(f"paired matrix {iteration + 1}/{repeats}", flush=True)
    with NativeWorker(executable) as worker:
        for size in (0, 4096, 262144):
            samples = []
            payload = "x" * size
            for n in range(warmups + repeats):
                assert worker.request("ping", value=payload) == payload
                if n >= warmups:
                    samples.append(worker.last_metrics.copy())
            report["ipc"][str(size)] = {"round_trip_ms": distribution([s["round_trip_ms"] for s in samples]),
                                        "samples": samples}
    report["performance"] = {}
    for impl in ("python", "cpp"):
        trials = [t[impl] for t in report["trials"]]
        report["performance"][impl] = {
            "case_core_ms": distribution([t["core_ms"] for t in trials]),
            "matrix_core_ms": distribution([sum(t[impl]["core_ms"] for t in report["trials"]
                                                 if t["iteration"] == n) for n in range(repeats)]),
            "peak_working_set_bytes": distribution([t["memory"]["peak_working_set_bytes"] for t in trials]),
            "peak_pagefile_bytes": distribution([t["memory"]["peak_pagefile_bytes"] for t in trials]),
            "incremental_private_peak_bytes": distribution([
                t["supervisor_and_child_memory"]["incremental_private_peak_bytes"] for t in trials]),
            "aggregate_private_peak_bytes": distribution([
                t["supervisor_and_child_memory"]["aggregate_private_peak_bytes"] for t in trials]),
        }
    report["functions"] = sum(c["functions"] for c in report["cases"])
    report["facts"] = sum(c["facts"] for c in report["cases"])
    report["implementation_unchanged"] = all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == value
                                            for name, value in report["implementation"].items())
    if not report["implementation_unchanged"]:
        raise ValueError("Implementation changed during benchmark")
    report["status"] = "complete"
    _save(out / "summary.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--reference-out", type=Path)
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--measurement", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--worker", type=Path, default=DEFAULT_WORKER)
    parser.add_argument("--golden", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=3)
    args = parser.parse_args(argv)
    if args.reference:
        result = reference(json.loads(read_bytes(args.reference)), args.reference_out,
                           history=args.history)
        print(json.dumps(result, allow_nan=False))
        return 0
    if not args.measurement or not args.out:
        parser.error("--measurement and --out are required")
    result = compare_suite(args.measurement, args.out, executable=args.worker, repeats=args.repeats,
                           warmups=args.warmups, golden=args.golden)
    if result["status"] == "complete":
        compact(args.out)  # Outside all core/memory sampling and completed trials.
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
