"""Повторный анализ наблюдений без запуска GUI и без допущений об исходных типах."""
from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dev_tools.experiments import nonfp_pilot as pilot  # noqa: E402


def observe(rows):
    results = []
    for project in pilot.PROJECTS:
        for arch in ("x64", "x86"):
            functions = [r for r in rows if r["project"] == project and r["arch"] == arch]
            binary = pilot.BUILD / "corpus" / arch / project / "pilot.dll"
            with pilot.pilot_worker() as engine:
                engine.begin(dict(binary_sha256=pilot.sha(binary), architecture="x86",
                                  bits=64 if arch == "x64" else 32, byte_order="little"))
                for row in functions:
                    path = pilot.BUILD / "observations/B" / arch / project / (row["name"] + ".artifacts.json")
                    engine.request("normalize", address=row["address"], revision="r0", nonfp=True,
                                   artifacts=json.loads(path.read_bytes()))
                engine.analyze_semantics()
                model = engine.semantic()
            for row in functions:
                subject = next(e["id"] for e in model["entities"] if e["kind"] == "function" and
                               e["anchor"]["address"] == row["address"])
                facts = {f["predicate"]: f["claims"][0]["value"] for f in model["facts"]
                         if f["subject"] == subject and len(f["claims"]) == 1}
                results.append(dict(name=row["name"], arch=arch, observer=facts["nonfp.observer"],
                                    calls=facts["semantics.calls"], coverage=facts["semantics.address_coverage"]))
    return results


def repeat(row):
    name, project, arch = row["name"], row["project"], row["arch"]
    plan = json.loads((pilot.BUILD / "plans" / arch / (name + ".json")).read_bytes())
    binary = pilot.BUILD / "corpus" / arch / project / "pilot.dll"
    assert pilot.sha(binary) == plan["binary_sha256"]
    address = row["address"]
    out = pilot.BUILD / "repeated" / arch / (name + ".pdg")
    out.parent.mkdir(exist_ok=True, parents=True)
    pilot.run_engine("C", binary, [f"afn {name} @ {address:#x}", f"e ghidra.nativeaddr={address:#x}",
                                   f'e ghidra.nativemask={plan["mask"]}',
                                   pilot.redirect(f"pdg @ {address:#x}", out)], out.with_suffix(".log"))
    assert pilot.sha(out) == row["C_sha256"]
    return pilot.sha(out)


if __name__ == "__main__":
    verification = json.loads((pilot.BUILD / "verification.json").read_bytes())
    observations = observe(verification)
    pilot.write(pilot.BUILD / "observer.json", observations)
    hashes = {row["name"]: repeat(row) for row in verification if row["raw_changed"]}
    pilot.write(pilot.BUILD / "repeated.json", hashes)
    print(f"Observed {len(observations)} cases. Reproduced {len(hashes)} raw C changes.")
