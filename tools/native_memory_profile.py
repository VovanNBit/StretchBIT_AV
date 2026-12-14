"""Отдельный диагностический профиль аллокаций; не используется для timing/memory gate."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psutil

from analyzer.native_model import canonical
from analyzer.native_worker import NativeWorker


def profile(prepared: dict, executable: Path, *, client_path: Path | None = None) -> dict:
    client = NativeWorker
    if client_path:
        spec = importlib.util.spec_from_file_location("profile_native_client", client_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        client = module.NativeWorker
    report = {"kind": "native-allocation-profile", "case": prepared["id"], "phases": [],
              "caveat": "Diagnostic overhead; tracemalloc excludes native/CRT heaps. "
                        "C++ counters count requested bytes, not OS commit/allocator headers."}
    parent = psutil.Process()
    tracemalloc.start(12)
    worker = client(executable)
    child = psutil.Process(worker.pid)

    @contextmanager
    def phase(name):
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        start = time.perf_counter()
        yield
        live, peak = tracemalloc.get_traced_memory()
        snapshot = tracemalloc.take_snapshot()
        report["phases"].append({
            "phase": name, "wall_ms_diagnostic": (time.perf_counter() - start) * 1000,
            "python_live_bytes": live, "python_retained_delta_bytes": live - before,
            "python_peak_bytes": peak, "python_extra_peak_bytes": max(0, peak - before),
            "parent_private_bytes": parent.memory_info().private,
            "child_private_bytes": child.memory_info().private,
            "python_top_live": [{"location": str(s.traceback), "bytes": s.size, "blocks": s.count}
                                for s in snapshot.statistics("lineno")[:18]],
            "worker_memory": worker.request("memory")})

    try:
        with phase("begin"):
            worker.begin(prepared["context"])
        with phase("normalize"):
            for function in prepared["functions"]:
                worker.request("normalize", address=function["address"], revision="r0",
                               artifacts=function["artifacts"])
        with phase("validate"):
            worker.request("validate")
        with phase("export_full_materialized"):
            data = worker.export()
        with phase("semantic_materialized_with_full_retained"):
            semantic = worker.semantic()
        with phase("python_recanonicalize_full"):
            raw = canonical(data).encode()
            report["model_sha256"] = hashlib.sha256(raw).hexdigest()
            report["full_wire_bytes"] = len(raw)
        del raw
        with phase("python_recanonicalize_semantic"):
            raw = canonical(semantic).encode()
            report["semantic_sha256"] = hashlib.sha256(raw).hexdigest()
            report["semantic_wire_bytes"] = len(raw)
        report["facts"] = len(data["facts"])
        report["build"] = worker.manifest
        report["input_base64_bytes"] = sum(len(a["raw_b64"]) for f in prepared["functions"]
                                           for a in f["artifacts"])
        report["input_raw_bytes"] = sum(len(a["raw_b64"]) * 3 // 4 - a["raw_b64"].count("=")
                                        for f in prepared["functions"] for a in f["artifacts"])
    finally:
        worker.close()
        tracemalloc.stop()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--client", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out уже существует")
    prepared = json.loads(args.prepared.read_text(encoding="utf-8"))
    report = profile(prepared, args.worker, client_path=args.client)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
