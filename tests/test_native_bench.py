"""Измерительный стенд не выдаёт покрытие/красивый C за доказательство точности."""
import copy
import os

import pytest

from analyzer.native_profile import sha256_file
from bench import native
from bench.native_build import CASES, build_identity, expectations, inside, save_json, verify_build


def test_corpus_has_optimized_code_and_layout_cases():
    oracle = expectations(CASES / "expectations.json")
    features = {feature for f in oracle["functions"] for feature in f["features"]}
    assert {"padding", "loop", "recursion", "stack", "indirect-call",
            "tail-call-candidate", "inlining-candidate", "mixed-arguments"} <= features
    assert oracle["layouts"]["Record"]["members"]["value"] == 4
    assert len(oracle["functions"]) == 12


def test_metrics_distinguish_coverage_from_accuracy():
    metrics = native.function_metrics(["one", "two"], [
        {"name": "one", "discovered": True, "decompiled": True, "warning_lines": 2},
        {"name": "two", "discovered": False},
    ])
    assert metrics["known_entry_recall"] == 0.5
    assert metrics["decompilation_coverage"] == 0.5
    assert metrics["warning_lines"] == 2
    assert metrics["type_accuracy"] is None
    assert metrics["semantic_equivalence"] is None
    assert metrics["function_boundary_precision"] is None


@pytest.mark.parametrize("relative", ["../elsewhere", "../../secret", str(CASES.resolve())])
def test_manifest_paths_cannot_escape_dataset(tmp_path, relative):
    with pytest.raises(ValueError):
        inside(tmp_path, relative)


def _report():
    return {
        "kind": "native-measurement", "schema_version": 1,
        "build_id": "same-build", "oracle_sha256": "same-oracle",
        "profile": {"id": "rizin-standard-v1"}, "limits": {"timeout": 30},
        "environment": {"engine": {"sha256": "same-engine"}},
        "cases": [{
            "id": "x64-O2-none", "status": "complete", "binary_sha256": "same-binary", "elapsed": 1,
            "metrics": {"known_entries_found": 1, "known_functions_decompiled": 1, "warning_lines": 1},
            "functions": [{"name": "one", "code_sha256": "code1"}],
        }],
    }


def test_paired_comparison_reports_differences_not_semantic_improvement(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    report = _report()
    save_json(before / "summary.json", report)
    report["cases"][0]["metrics"]["warning_lines"] = 0
    report["cases"][0]["functions"][0]["code_sha256"] = "code2"
    save_json(after / "summary.json", report)
    comparison = native.compare_runs(before, after)
    assert comparison["semantic_improvement"] is None
    assert comparison["cases"][0]["metric_deltas"]["warning_lines"] == -1
    assert comparison["cases"][0]["changed_code"] == ["one"]


@pytest.mark.parametrize("change", ["build", "oracle", "matrix", "binary"])
def test_paired_comparison_rejects_unpaired_inputs(tmp_path, change):
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    report = _report()
    altered = copy.deepcopy(report)
    if change == "build":
        altered["build_id"] = "different"
    elif change == "oracle":
        altered["oracle_sha256"] = "different"
    elif change == "matrix":
        altered["cases"] = []
    else:
        altered["cases"][0]["binary_sha256"] = "different"
    save_json(before / "summary.json", report)
    save_json(after / "summary.json", altered)
    with pytest.raises(ValueError):
        native.compare_runs(before, after)


def test_changed_artifacts_are_rejected_before_measurement(tmp_path):
    source = tmp_path / "corpus.c"
    oracle = tmp_path / "expectations.json"
    source.write_bytes(b"source")
    oracle.write_bytes(b"oracle")
    suite = {
        "kind": "native-build", "schema_version": 1, "status": "complete",
        "variants": [{"id": "x64-O2", "arch": "x64", "optimization": "O2",
                      "artifacts": {}, "compiler_files": {}, "commands": []}],
        "source": {"path": source.name, "sha256": sha256_file(source)},
        "oracle": {"path": oracle.name, "sha256": sha256_file(oracle)},
    }
    suite["build_id"] = build_identity(suite)
    save_json(tmp_path / "build.json", suite)
    assert verify_build(tmp_path)["status"] == "complete"
    source.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Хеш"):
        verify_build(tmp_path)


def test_unknown_discovery_is_not_reported_as_zero_recall():
    metrics = native.function_metrics(["one"], [], discovery_evaluated=False)
    assert metrics["known_entries_found"] is None
    assert metrics["known_entry_recall"] is None


@pytest.mark.parametrize("discovered,broken", [(False, False), (True, False), (True, True)])
def test_measurement_keeps_baseline_read_only_and_exposes_errors(tmp_path, monkeypatch, discovered, broken):
    from types import SimpleNamespace
    from analyzer.rizin import CommandOutput, SessionLimits
    commands = []
    binary = tmp_path / "corpus.dll"
    pdb = tmp_path / "corpus.pdb"
    binary.write_bytes(b"fixture")
    pdb.write_bytes(b"symbols")
    monkeypatch.setattr(native, "exported_entries", lambda _path: {"one": 4096})

    class Session:
        analysis_command = "aaa"
        startup_stdout = b"ready"
        stderr_bytes = b"ERROR: existing analysis limitation\n"
        stderr_truncated = False
        stderr_error = ""
        proc = SimpleNamespace(pid=os.getpid())

        def __init__(self, _binary, **_kwargs):
            pass

        def command(self, command, **_kwargs):
            commands.append(command)
            if command == "aflj":
                text = '[{"offset":4096}]' if discovered else "[]"
            elif command.startswith("afbj"):
                text = '[{"addr":4096,"ninstr":1}]'
            elif command.startswith("pdg @"):
                text = "// WARNING: preserved\nint one(void) { return 1; }"
            elif command.startswith("pdgj"):
                text = '{"code":"int one(void) { return 1; }"}'
            elif command.startswith("pdgx"):
                text = "malformed XML" if broken else "<result><function><ast/></function></result>"
            elif command == "e asm.arch":
                text = "x86"
            else:
                text = "{}"
            return CommandOutput(command, text.encode(), 0.001)

        def close(self):
            pass

    monkeypatch.setattr(native.rizin, "RizinSession", Session)
    variant = {"id": "x64-O2", "arch": "x64", "optimization": "O2",
               "artifacts": {"corpus.dll": {"path": binary.name}, "corpus.pdb": {"path": pdb.name}}}
    oracle = {"functions": [{"name": "one", "prototype": "must not be supplied to analysis"}]}
    result = native._measure_case(tmp_path, variant, "none", tmp_path / "measurement", oracle, SessionLimits())
    assert not any(c.startswith(("af ", "afs ", "afvt ", "afb+", "td ", "idp ")) for c in commands)
    assert not any("must not" in c for c in commands)
    assert result["metrics"]["known_entries_found"] == int(discovered)
    assert result["metrics"]["engine_error_lines"] == 1
    assert (tmp_path / "measurement/session.stderr").read_bytes() == Session.stderr_bytes
    if not discovered:
        assert not any(c.startswith("pdg") for c in commands)
    elif broken:
        assert result["status"] == "incomplete" and result["errors"]
        assert result["metrics"]["known_functions_decompiled"] == 0
    else:
        assert result["status"] == "complete-with-diagnostics"
        assert result["metrics"]["known_functions_decompiled"] == 1
        assert result["metrics"]["warning_lines"] == 1


@pytest.mark.bench
@pytest.mark.skipif(os.environ.get("STRETCHBIT_NATIVE_BENCH") != "1",
                    reason="opt-in: нужен MSVC и Rizin; STRETCHBIT_NATIVE_BENCH=1")
def test_real_corpus_build_measure_and_repeat(tmp_path):
    from bench.native_build import build_suite
    build = tmp_path / "build"
    build_suite(build, arches=("x64",), optimizations=("Od", "O2"))
    first, second = tmp_path / "first", tmp_path / "second"
    report = native.measure_suite(build, first, symbols=("none",))
    assert report["status"] in ("complete", "complete-with-diagnostics")
    assert all(c["metrics"]["known_entry_recall"] == 1 for c in report["cases"])
    assert report["execute_samples"] is False
    native.measure_suite(build, second, symbols=("none",))
    comparison = native.compare_runs(first, second)
    assert all(not c["changed_code"] for c in comparison["cases"])
    assert all(not any(c["metric_deltas"].values()) for c in comparison["cases"])
