"""Независимые source/PDB evaluators по сохранённому корпусу; baseline не запускается/не меняется."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pefile

from bench.native_accuracy import canonical_type, scalar_score
from bench.native_build import inside, verify_build
from bench.native_pdb import inspect_pdb
from bench.native_artifacts import read_bytes


def pe_identity(path):
    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                                          pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    records = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if entry.struct.Type != 2 or not 24 <= entry.struct.SizeOfData <= 4096:
            continue
        data = pe.__data__[entry.struct.PointerToRawData:entry.struct.PointerToRawData + entry.struct.SizeOfData]
        if data.startswith(b"RSDS"):
            records.append({"guid_hex": data[4:20].hex(), "age": struct.unpack_from("<I", data, 20)[0]})
    result = {"codeview": records, "image_base": pe.OPTIONAL_HEADER.ImageBase,
              "sections": [s.VirtualAddress for s in pe.sections],
              "byte_sections": [{"rva": s.VirtualAddress, "size": s.SizeOfRawData,
                                 "file_offset": s.PointerToRawData} for s in pe.sections],
              "exports": {(s.name or b"").decode("ascii"): s.address
                          for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}}
    pe.close()
    return result


def run(build, measurement):
    suite = verify_build(build)
    contracts_path = ROOT / "bench/native_cases/type_oracles.json"
    contracts = json.loads(contracts_path.read_text(encoding="utf-8"))["functions"]
    expected_types = {f"{name}:return": value["return"] for name, value in contracts.items()}
    for name, value in contracts.items():
        expected_types.update({f"{name}:arg{n}": arg for n, arg in enumerate(value["arguments"])})
    expected_counts = {name: len(value["arguments"]) for name, value in contracts.items()}

    def captured(root, record):
        path = inside(root, record["stdout"])
        raw = read_bytes(path, maximum=16 * 1024**2)
        if record.get("sha256") and hashlib.sha256(raw).hexdigest() != record["sha256"]:
            raise ValueError("Transcript hash changed")
        return json.loads(raw)

    report = {"schema": "native-quality-initial-v1", "build_id": suite["build_id"], "pdb": [], "cases": [],
              "contract_sha256": hashlib.sha256(contracts_path.read_bytes()).hexdigest(),
              "implementation": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in
                                 ("bench/native_accuracy.py", "bench/native_pdb.py",
                                  "dev_tools/benchmarks/native_quality_report.py")},
              "scope": "Finite source contracts and matching compiler PDB exported-root extents; "
                       "not complete arbitrary function discovery, CFG or semantic accuracy",
              "native_high_level_type_accuracy": None, "arbitrary_binary_cfg_accuracy": None}
    for variant in suite["variants"]:
        binary_path = build / variant["artifacts"]["corpus.dll"]["path"]
        identity = pe_identity(binary_path)
        binary_bytes = binary_path.read_bytes()
        pdb = inspect_pdb(build / variant["artifacts"]["corpus.pdb"]["path"])
        matches = any(c["guid_hex"] == pdb["guid_hex"] and c["age"] == pdb["age"] for c in identity["codeview"])
        if not matches:
            raise ValueError(f"{variant['id']}: PDB GUID/age does not match PE")
        observed_types, observed_counts = {}, {}
        extents = {}
        for name in contracts:
            declaration = pdb["functions"].get(name, {})
            observed_counts[name] = declaration.get("argument_count")
            observed_types[f"{name}:return"] = declaration.get("return_type")
            for n in range(len(contracts[name]["arguments"])):
                args = declaration.get("arguments", [])
                observed_types[f"{name}:arg{n}"] = args[n] if n < len(args) else None
            proc = pdb["procedures"].get(name)
            if proc and 1 <= proc["section"] <= len(identity["sections"]):
                entry = identity["image_base"] + identity["sections"][proc["section"] - 1] + proc["section_offset"]
                if entry != identity["image_base"] + identity["exports"][name]:
                    raise ValueError("PDB procedure/export address mismatch")
                extents[name] = [entry, entry + proc["code_size"]]
        report["pdb"].append({"id": variant["id"], "identity_matches": matches,
                              "declared_types": scalar_score(expected_types, observed_types),
                              "argument_counts": scalar_score(expected_counts, observed_counts),
                              "data": pdb})
        for track in ("none", "pdb"):
            case_root = measurement / f"{variant['id']}-{track}"
            case = json.loads((case_root / "case.json").read_text(encoding="utf-8"))
            actual_types, counts, entries, ends, symbol_names = {}, {}, {}, {}, {}
            byte_fidelity = {"matched": 0, "mismatched": 0, "unknown": 0}
            for record in case["commands"]:
                if not record["command"].startswith("aoj "):
                    continue
                for row in captured(case_root, record):
                    if not isinstance(row.get("bytes"), str) or not isinstance(row.get("addr"), int):
                        byte_fidelity["unknown"] += 1
                        continue
                    raw = bytes.fromhex(row["bytes"])
                    rva = row["addr"] - identity["image_base"]
                    section = next((s for s in identity["byte_sections"]
                                    if s["rva"] <= rva and rva + len(raw) <= s["rva"] + s["size"]), None)
                    if section is None:
                        byte_fidelity["unknown"] += 1
                    else:
                        offset = section["file_offset"] + rva - section["rva"]
                        byte_fidelity["matched" if binary_bytes[offset:offset + len(raw)] == raw
                                      else "mismatched"] += 1
            for function in case["functions"]:
                name = function["name"]
                matching = [r for r in case["commands"] if r["command"].endswith(f"@ {hex(function['address'])}")]
                signature = next((r for r in matching if r["command"].startswith("afsj ")), None)
                info = next((r for r in matching if r["command"].startswith("afij ")), None)
                if signature:
                    value = captured(case_root, signature)
                    actual_types[f"{name}:return"] = canonical_type(value.get("ret"))
                    counts[name] = len(value["args"]) if isinstance(value.get("args"), list) else None
                    for n, _ in enumerate(contracts[name]["arguments"]):
                        args = value.get("args", [])
                        actual_types[f"{name}:arg{n}"] = canonical_type(args[n].get("type")) if n < len(args) else None
                if info:
                    value = captured(case_root, info)
                    if len(value) == 1:
                        row = value[0]
                        entries[name] = row.get("offset")
                        ends[name] = row["offset"] + row["size"] if "offset" in row and "size" in row else None
                        symbol_names[name] = row.get("name")
            report["cases"].append({
                "id": case_root.name, "types": scalar_score(expected_types, actual_types),
                "argument_counts": scalar_score(expected_counts, counts),
                "exported_root_entries": scalar_score({k: e[0] for k, e in extents.items()}, entries),
                "exported_root_ends": scalar_score({k: e[1] for k, e in extents.items()}, ends),
                "exported_root_names": scalar_score({k: k for k in contracts}, symbol_names),
                "aoj_bytes_vs_independent_pe_file": byte_fidelity,
                "observed_types": actual_types, "observed_argument_counts": counts})
    report["pdb_track_comparison"] = []
    for n in range(0, len(report["cases"]), 2):
        before, after = report["cases"][n:n + 2]
        report["pdb_track_comparison"].append({
            "variant": before["id"].removesuffix("-none"),
            "reported_prototype_types_identical": before["observed_types"] == after["observed_types"],
            "reported_argument_counts_identical": (
                before["observed_argument_counts"] == after["observed_argument_counts"])})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--measurement", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out уже существует")
    report = run(args.build, args.measurement)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
