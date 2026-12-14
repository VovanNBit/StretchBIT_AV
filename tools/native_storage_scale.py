"""Отдельный 100k/500k/1M storage-профиль под прежним Job; не memory gate и не IPC benchmark."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.native_model import canonical, unknown
from analyzer.native_profile import content_id
from analyzer.native_worker import WorkerLimits, _Process


def oracle(count: int) -> str:
    """Независимый Python codec/ID oracle: все fact rows, без миллионного dict-снимка."""
    context = {"binary_sha256": "a" * 64, "architecture": "x86", "bits": 64, "byte_order": "little"}
    subjects = ["function:" + content_id(["native-observation-v1", context, "function", "image",
                                         {"scale_group": n}]) for n in range((count + 63) // 64)]
    source = "source:" + content_id({
        "channel": "scale", "raw_sha256": hashlib.sha256(b"scale-storage-v1").hexdigest(),
        "locator": "experiment", "command": "synthetic-only", "producer": "native-storage-v1"})
    identities = [("fact:" + content_id([subjects[n // 64], "slot" + str(n % 64), "scale"]), n)
                  for n in range(count)]
    identities.sort()
    digest = hashlib.sha256()
    for key, n in identities:
        original = n if n % 11 else unknown("synthetic unknown retained")

        def claim(value, index=n):
            return {"value": value, "confidence": "unknown" if isinstance(value, dict) else "reported",
                    "basis": ["scale-input"], "evidence": [{"source": source, "selector": "/facts/" + str(index)}]}

        before = [claim(original)]
        if n % 97 == 0:
            before.append(claim(n + 1))
        before.sort(key=lambda c: canonical([c["value"], c["confidence"], c["basis"]]))
        history = [{"revision": "r0", "change": "added", "claims": before}]
        if n % 8 == 0:
            after = [claim(original if n % 16 else n + 2)]
            same = ([canonical([c["value"], c["confidence"], c["basis"]]) for c in before] ==
                    [canonical([c["value"], c["confidence"], c["basis"]]) for c in after])
            history.append({"revision": "r1", "change": "unchanged" if same else "changed", "claims": after})
        fact = {"id": key, "subject": subjects[n // 64], "predicate": "slot" + str(n % 64),
                "channel": "scale", "history": history}
        digest.update(canonical(fact).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def trial(executable: Path, count: int) -> dict:
    import _winapi

    process = _Process(executable, WorkerLimits())
    output, errors = bytearray(), bytearray()
    overflow = threading.Event()

    def drain(stream, target):
        while chunk := stream.read(65536):
            if len(target) + len(chunk) > 1024**2:
                overflow.set()
                process.kill()
                return
            target.extend(chunk)

    threads = [threading.Thread(target=drain, args=(process.stdout, output), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, errors), daemon=True)]
    for thread in threads:
        thread.start()
    start = time.monotonic()
    timed_out = False
    try:
        process.stdin.write(f"{count}\n".encode())
        while _winapi.WaitForSingleObject(process.handle, 100) != 0:
            if time.monotonic() - start > 120:
                timed_out = True
                process.kill()
                break
        _winapi.WaitForSingleObject(process.handle, 5000)
        for thread in threads:
            thread.join(3)
        rows = [json.loads(line) for line in output.splitlines()]
        return {"target_facts": count, "phases": rows, "wall_seconds": time.monotonic() - start,
                "exit_code": _winapi.GetExitCodeProcess(process.handle), "timed_out": timed_out,
                "output_overflow": overflow.is_set(), "stderr": errors.decode("utf-8", "replace"),
                "job": process.memory() if process.job else None}
    finally:
        process.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out уже существует")
    manifest = json.loads(args.executable.with_name("build.json").read_text(encoding="utf-8"))
    if not manifest.get("storage_experiment") or manifest["status"] != "complete":
        parser.error("Нужна отдельная --storage-experiment сборка")
    if hashlib.sha256(args.executable.read_bytes()).hexdigest() != manifest["binary_sha256"]:
        parser.error("Хеш бинарника не совпадает")
    report = {"kind": "standalone-storage-scale-v1", "limits": {"job_bytes": 1024**3, "cpu_seconds": 120,
              "deadline_seconds": 120}, "build": manifest, "trials": [],
              "caveat": "Not the standard IPC profile. Standard fact/frame/result limits are unchanged."}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    for count in (100000, 500000, 1000000):
        result = trial(args.executable.resolve(), count)
        completed = next((p for p in result["phases"] if p["phase"] == "complete"), None)
        if completed:
            expected = oracle(count)
            result["python_fact_rows_sha256"] = expected
            result["all_fact_rows_match"] = expected == completed["fact_rows_sha256"]
        report["trials"].append(result)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(count, "complete" if completed else "bounded failure", result.get("all_fact_rows_match"), flush=True)


if __name__ == "__main__":
    main()
