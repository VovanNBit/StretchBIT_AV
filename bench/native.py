"""Парные измерения native-декомпиляции. Не исполняет исследуемые DLL.

Этап 2 измеряет обнаружение известных экспортированных входов и доступность
декомпиляции/структурированных данных. Это НЕ оценка семантической эквивалентности.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict
from pathlib import Path

from analyzer import rizin
from analyzer.native_profile import BASELINE, content_id, fingerprint_tree, sha256_file
from bench.native_build import expectations, inside, load_json, save_json, verify_build

ROOT = Path(__file__).resolve().parent.parent


def exported_entries(path: Path) -> dict[str, int]:
    import pefile
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        result = {}
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for symbol in exports.symbols if exports else ():
            if not symbol.name or symbol.forwarder:
                continue
            name = symbol.name.decode("ascii")
            name = re.sub(r"@\d+$", "", name.lstrip("_"))
            if name in result:
                raise ValueError(f"Неоднозначный экспорт: {name}")
            result[name] = pe.OPTIONAL_HEADER.ImageBase + symbol.address
        return result
    finally:
        pe.close()


def environment_manifest() -> dict:
    if not rizin.available():
        raise FileNotFoundError("Не найден комплект Rizin/rz-ghidra")
    result = subprocess.run([str(rizin.RIZIN), "-v"], capture_output=True, timeout=15,
                            creationflags=rizin.NO_WINDOW if os.name == "nt" else 0)
    if result.returncode:
        raise RuntimeError("Не удалось получить версию Rizin")
    packages = {}
    for package in ("capstone", "pefile", "psutil"):
        try:
            packages[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            packages[package] = None
    implementation = [
        "analyzer/rizin.py", "analyzer/native_profile.py", "bench/native.py",
        "bench/native_build.py", "dev_tools/benchmarks/decompiler_bench.py",
        "analyzer/native_model.py", "analyzer/native_normalize.py", "analyzer/native_pcode.py",
        "analyzer/native_correlate.py", "bench/native_observe.py",
    ]
    return {
        "python": platform.python_version(), "platform": platform.platform(), "packages": packages,
        "rizin_version": (result.stdout + result.stderr).decode("utf-8", "replace").strip(),
        "engine": fingerprint_tree(rizin.RIZIN_DIR),
        "sleigh": fingerprint_tree(rizin.SLEIGH),
        "implementation": {p: sha256_file(ROOT / p) for p in implementation},
    }


def function_metrics(expected: list[str], functions: list[dict], *, discovery_evaluated: bool = True) -> dict:
    discovered = sum(f["discovered"] for f in functions)
    decompiled = sum(f.get("decompiled", False) for f in functions)
    return {
        "known_entries": len(expected), "known_entries_found": discovered if discovery_evaluated else None,
        "known_entry_recall": discovered / len(expected) if expected and discovery_evaluated else None,
        "known_functions_decompiled": decompiled,
        "decompilation_coverage": decompiled / len(expected) if expected else None,
        "warning_lines": sum(f.get("warning_lines", 0) for f in functions),
        # Null is deliberate: declarations/source-level shapes alone are not a semantic oracle.
        "semantic_equivalence": None, "type_accuracy": None, "function_boundary_precision": None,
    }


def _measure_case(build: Path, variant: dict, symbols: str, out: Path, oracle: dict,
                  limits: rizin.SessionLimits) -> dict:
    binary = inside(build, variant["artifacts"]["corpus.dll"]["path"])
    entries = exported_entries(binary)
    names = [entry["name"] for entry in oracle["functions"]]
    out.mkdir(parents=True, exist_ok=False)
    case = {
        "id": f"{variant['id']}-{symbols}", "variant": variant["id"], "symbols": symbols,
        "binary_sha256": sha256_file(binary), "arch": variant["arch"],
        "optimization": variant["optimization"], "status": "running",
        "commands": [], "functions": [], "errors": [], "peak_working_set_bytes": None,
    }
    started = time.perf_counter()
    session = None
    discovery_evaluated = False

    def capture(command: str, label: str, *, timeout=None) -> str:
        index = len(case["commands"])
        target = f"{index:04}-{label}.stdout"
        record = {"command": command, "stdout": target}
        case["commands"].append(record)
        try:
            response = session.command(command, timeout=timeout)
            (out / target).write_bytes(response.stdout)
            record.update(elapsed=response.elapsed, sha256=sha256_file(out / target), status="complete")
        except rizin.RizinError as exc:
            (out / target).write_bytes(exc.partial)
            record.update(status="failed", error=str(exc), partial=True)
            raise
        try:
            import psutil
            memory = psutil.Process(session.proc.pid).memory_info()
            peak = getattr(memory, "peak_wset", None)
            if peak is not None:
                case["peak_working_set_bytes"] = max(case["peak_working_set_bytes"] or 0, peak)
        except ImportError:
            pass  # необязательная метрика; отсутствие остаётся null
        except psutil.Error:
            pass  # процесс мог завершиться между ответом и чтением необязательной метрики
        return response.text

    def capture_json(command: str, label: str):
        return json.loads(capture(command, label))

    try:
        session = rizin.RizinSession(binary, limits=limits)
        (out / "startup.stdout").write_bytes(session.startup_stdout)
        if symbols == "pdb":
            pdb = inside(build, variant["artifacts"]["corpus.pdb"]["path"])
            capture("idp " + rizin.quote(pdb.as_posix()), "load-pdb")
        capture(session.analysis_command, "analysis", timeout=limits.analysis_timeout)
        found = capture_json("aflj", "functions")
        if not isinstance(found, list):
            raise ValueError("aflj не вернул список")
        case["analysis_command"] = session.analysis_command
        case["reported_functions"] = len(found)
        found_addresses = {int(f["offset"]) for f in found[:BASELINE.max_functions]}
        discovery_evaluated = True
        case["functions"] = [
            {"name": name, "address": entries.get(name), "discovered": entries.get(name) in found_addresses,
             "decompiled": False} for name in names]
        # Baseline configuration and decoder identity are recorded, not silently assumed.
        capture_json("elj", "configuration")
        capture("Laj", "architecture-plugins")
        capture_json("Lcj", "core-plugins")
        case["decoder"] = capture("e asm.arch", "decoder").strip()
        for item in case["functions"]:
            name, address = item["name"], item["address"]
            if address is None:
                case["errors"].append(f"В эталонной DLL нет экспорта {name}")
                continue
            if not item["discovered"]:
                continue  # do not repair the baseline by forcing af at known source addresses
            suffix = f" @ {address:#x}"
            try:
                capture_json("afij" + suffix, name + "-info")
                blocks = capture_json("afbj" + suffix, name + "-blocks")
                capture_json("afvlj" + suffix, name + "-variables")
                capture_json("afsj" + suffix, name + "-signature")
                capture_json("afxj" + suffix, name + "-xrefs")
                for index, block in enumerate(blocks):
                    count = int(block.get("ninstr", 0))
                    if count <= 0 or count > 10000:
                        raise ValueError(f"Неподдерживаемое число инструкций блока: {count}")
                    capture_json(f"aoj {count} @ {int(block['addr']):#x}", f"{name}-block-{index}-rzil")
                code = capture("pdg" + suffix, name + "-code")
                item["code_sha256"] = content_id(code.replace("\r\n", "\n"))
                item["warning_lines"] = sum("WARNING:" in line for line in code.splitlines())
                structured = capture_json("pdgj" + suffix, name + "-annotated")
                xml = capture("pdgx" + suffix, name + "-pdgx")
                tree = ET.fromstring(xml)
                item["decompiled"] = bool(code.strip() and structured.get("code", "").strip()
                                          and not structured.get("errors") and tree.find(".//ast") is not None)
                item["blocks"] = len(blocks)
                item["instructions"] = sum(int(b.get("ninstr", 0)) for b in blocks)
                if not item["decompiled"]:
                    raise ValueError(f"Нет полного результата pdg/pdgj/pdgx: {structured.get('errors', [])}")
            except rizin.RizinError:
                raise  # IPC failure poisons the session; do not continue on a desynchronized stream
            except (ValueError, KeyError, TypeError, ET.ParseError) as exc:
                item["error"] = f"{type(exc).__name__}: {exc}"
                case["errors"].append(f"{name}: {item['error']}")
        case["status"] = "complete"
    except Exception as exc:
        case["status"] = "failed"
        case["errors"].append(f"{type(exc).__name__}: {exc}")
        if isinstance(exc, rizin.RizinError) and not case["commands"]:
            (out / "startup.partial.stdout").write_bytes(exc.partial)
            (out / "session.stderr").write_bytes(exc.stderr)
            case["stderr_truncated"] = exc.stderr_truncated
    finally:
        if session is not None:
            session.close()  # drain stderr to EOF before saving: no stdout/stderr ordering assumption
            (out / "session.stderr").write_bytes(session.stderr_bytes)
            case["stderr_truncated"] = session.stderr_truncated
            case["stderr_error"] = session.stderr_error
            if session.stderr_truncated:
                case["status"] = "failed"
                case["errors"].append("Диагностика stderr превысила лимит")
            if session.stderr_error:
                case["status"] = "failed"
                case["errors"].append(f"Ошибка чтения stderr: {session.stderr_error}")
        case["elapsed"] = time.perf_counter() - started
        case["metrics"] = function_metrics(names, case["functions"], discovery_evaluated=discovery_evaluated)
        stderr = (out / "session.stderr").read_bytes() if (out / "session.stderr").is_file() else b""
        case["metrics"]["engine_error_lines"] = sum(
            bool(re.search(rb"\b(?:ERROR|FATAL)\b", line)) for line in stderr.splitlines())
        if case["status"] == "complete" and (
                case["errors"] or case["metrics"]["known_functions_decompiled"] != len(names)):
            case["status"] = "incomplete"
        if case["status"] == "complete" and case["metrics"]["engine_error_lines"]:
            case["status"] = "complete-with-diagnostics"
        save_json(out / "case.json", case)
    return case


def measure_suite(build: Path, out: Path, *, symbols=("none", "pdb"),
                  limits: rizin.SessionLimits | None = None, progress=None) -> dict:
    if not symbols or set(symbols) - {"none", "pdb"}:
        raise ValueError("Неизвестный/пустой режим символов")
    limits = limits or rizin.SessionLimits()
    build = build.resolve()
    suite = verify_build(build)
    oracle = expectations(inside(build, suite["oracle"]["path"]))
    environment = environment_manifest()
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {
        "schema_version": 1, "kind": "native-measurement", "stage": 2, "mode": "baseline",
        "build_id": suite["build_id"], "build_directory": str(build),
        "profile": BASELINE.manifest(), "limits": asdict(limits), "environment": environment,
        "oracle_sha256": suite["oracle"]["sha256"], "cases": [],
        "metric_scope": "known exported entry recall and decompilation coverage, NOT semantic accuracy",
        "execute_samples": False,
    }
    report["measurement_id"] = content_id({
        "build_id": report["build_id"], "profile": report["profile"], "limits": report["limits"],
        "environment": environment, "symbols": list(dict.fromkeys(symbols)),
    })
    # Keep the measured core sources even when the working tree has uncommitted changes.
    for relative, expected_hash in environment["implementation"].items():
        target = out / "implementation" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())
        if sha256_file(target) != expected_hash:
            raise RuntimeError(f"Реализация изменилась при начале измерения: {relative}")
    save_json(out / "manifest.json", {k: v for k, v in report.items() if k != "cases"})
    for variant in suite["variants"]:
        for track in dict.fromkeys(symbols):
            case_id = f"{variant['id']}-{track}"
            if progress:
                progress(case_id)
            case = _measure_case(build, variant, track, inside(out, case_id), oracle, limits)
            report["cases"].append(case)
            save_json(out / "summary.json", report)
    statuses = {c["status"] for c in report["cases"]}
    report["status"] = (
        "incomplete" if statuses - {"complete", "complete-with-diagnostics"} else
        "complete-with-diagnostics" if "complete-with-diagnostics" in statuses else "complete")
    # Detect accidental analysis writes/input changes; measurements must not mutate the build.
    verify_build(build)
    save_json(out / "summary.json", report)
    (out / "summary.md").write_text(summary_table(report) + "\n", encoding="utf-8")
    return report


def summary_table(report: dict) -> str:
    lines = [
        "# Native baseline — stage 2", "",
        "Known exported entries and decompilation availability; **not semantic accuracy**.", "",
        "| Case | Status | Entries found | Decompiled | Warnings | Engine errors | Seconds |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for case in report["cases"]:
        metrics = case["metrics"]
        lines.append(f"| {case['id']} | {case['status']} | "
                     f"{metrics['known_entries_found']}/{metrics['known_entries']} | "
                     f"{metrics['known_functions_decompiled']}/{metrics['known_entries']} | "
                     f"{metrics['warning_lines']} | {metrics['engine_error_lines']} | {case['elapsed']:.3f} |")
    lines.extend(["", "Semantic equivalence, type accuracy and boundary precision: **not measured**.",
                  "Raw command stdout, cumulative session stderr and build logs are retained.",
                  "Warning counts are diagnostic, not a quality score. Samples were not executed."])
    return "\n".join(lines)


def compare_runs(before: Path, after: Path) -> dict:
    left, right = load_json(before / "summary.json"), load_json(after / "summary.json")
    for report in (left, right):
        if report.get("kind") != "native-measurement" or report.get("schema_version") != 1:
            raise ValueError("Неизвестный формат измерения")
    if left["build_id"] != right["build_id"] or left["oracle_sha256"] != right["oracle_sha256"]:
        raise ValueError("Нельзя парно сравнивать разные сборки или эталоны")
    old = {c["id"]: c for c in left["cases"]}
    new = {c["id"]: c for c in right["cases"]}
    if old.keys() != new.keys():
        raise ValueError("Матрицы измерений различаются")
    rows = []
    for key, current in new.items():
        previous = old[key]
        if previous["binary_sha256"] != current["binary_sha256"]:
            raise ValueError(f"Разные бинарные файлы: {key}")
        old_functions = {f["name"]: f for f in previous["functions"]}
        changed = [f["name"] for f in current["functions"] if
                   f.get("code_sha256") != old_functions.get(f["name"], {}).get("code_sha256")]
        rows.append({
            "id": key, "before_status": previous["status"], "after_status": current["status"],
            "metric_deltas": {
                k: current["metrics"].get(k, 0) - previous["metrics"].get(k, 0)
                if current["metrics"].get(k, 0) is not None and previous["metrics"].get(k, 0) is not None else None
                for k in ("known_entries_found", "known_functions_decompiled", "warning_lines", "engine_error_lines")},
            "changed_code": changed, "elapsed_delta": current["elapsed"] - previous["elapsed"],
        })
    return {"schema_version": 1, "kind": "native-comparison", "cases": rows,
            "same_engine": left["environment"]["engine"]["sha256"] == right["environment"]["engine"]["sha256"],
            "same_profile": left["profile"] == right["profile"],
            "same_limits": left["limits"] == right["limits"],
            "semantic_improvement": None,
            "note": "Changes/coverage/warnings do not establish semantic improvement"}
