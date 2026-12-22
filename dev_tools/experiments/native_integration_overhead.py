"""Изолированные paired end-to-end замеры API; не benchmark solver и не приёмка GUI."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import psutil

from analyzer import rizin
from analyzer.native_integration import INTEGRATION_WORKER, decompile_experimental


def child(args):
    start = time.perf_counter()
    if args.mode == "baseline":
        with rizin.RizinSession(args.binary) as engine:
            engine.functions()
            result = engine.decompile_result(args.address)
        applied, code = False, result.raw_stdout
    else:
        worker = ((ROOT / "build/analysis-worker-stage6/analysis-worker.exe") if args.mode == "initial"
                  else INTEGRATION_WORKER)
        result = decompile_experimental(args.binary, args.address, worker_path=worker)
        applied, code = result.applied, result.result.raw_stdout
    print(json.dumps({"api_seconds": time.perf_counter() - start, "applied": applied,
                      "code_sha256": hashlib.sha256(code).hexdigest()}))


def trial(binary, address, mode):
    process = subprocess.Popen([sys.executable, "-X", "utf8", __file__, "--child", "--binary", str(binary),
                                "--address", str(address), "--mode", mode],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    parent = psutil.Process(process.pid)
    stop, samples = threading.Event(), []

    def sample():
        while not stop.is_set():
            total = 0
            try:
                for proc in [parent, *parent.children(recursive=True)]:
                    try:
                        total += proc.memory_info().private
                    except psutil.Error:
                        pass
                samples.append(total)
            except psutil.Error:
                pass
            stop.wait(0.005)

    thread = threading.Thread(target=sample, daemon=True)
    thread.start()
    try:
        stdout, stderr = process.communicate(timeout=180)
    except subprocess.TimeoutExpired:
        process.kill()
        raise
    finally:
        stop.set()
        thread.join(2)
    if process.returncode:
        raise RuntimeError(stderr.decode("utf-8", "replace"))
    value = json.loads(stdout)
    return dict(value, aggregate_private_peak_bytes=max(samples, default=0), samples=len(samples), mode=mode)


def measure(out, repeats):
    if not 3 <= repeats <= 5:
        raise ValueError("Для этой серии нужно явно3–5 повторов")
    if out.exists():
        raise FileExistsError(out)
    iteration = ROOT / "reports/native/engine-integration/iteration2"
    dll = iteration / "build-r1/x64/cases.dll"
    with rizin.RizinSession(dll) as engine:
        exports = {e["name"]: e["vaddr"] for e in json.loads(engine.cmd("iEj"))}
    report = {"schema": "native-integration-overhead-v1", "repeats": repeats, "sample_interval_ms": 5,
              "scope": ("fresh Python process per trial; private Python+Rizin+worker family peak, "
                        "API time excludes imports"),
              "caveats": "Not incremental solver peak; sampled peak approximate; no concurrency with tests/builds",
              "binary_sha256": hashlib.sha256(dll.read_bytes()).hexdigest(), "trials": [], "medians": {}}
    evaluation = json.loads((iteration / "evaluation/summary.json").read_bytes())
    for name in ("hinge", "above", "walk"):
        expected = next(c for c in evaluation["cases"] if c["variant"] == "x64" and c["name"] == name)
        for n in range(repeats):
            modes = ("baseline", "initial", "current") if n % 2 == 0 else ("current", "initial", "baseline")
            for mode in modes:
                row = trial(dll, exports[name], mode)
                applied = mode == "current" and name != "walk" or mode == "initial" and name == "hinge"
                assert row["applied"] == applied, (name, mode, row)
                assert row["code_sha256"] == expected["result_code" if applied else "baseline_code"]["sha256"]
                report["trials"].append(dict(row, function=name, repetition=n))
        medians = {}
        for mode in ("baseline", "initial", "current"):
            rows = [r for r in report["trials"] if r["function"] == name and r["mode"] == mode]
            assert len({r["code_sha256"] for r in rows}) == 1
            medians[mode] = {k: statistics.median(r[k] for r in rows)
                             for k in ("api_seconds", "aggregate_private_peak_bytes")}
        report["medians"][name] = medians
        print(name, json.dumps(medians), flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--address", type=int)
    parser.add_argument("--mode", choices=("baseline", "initial", "current"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--repeats", type=int)
    args = parser.parse_args()
    if args.child:
        child(args)
    else:
        measure(args.out, args.repeats)
