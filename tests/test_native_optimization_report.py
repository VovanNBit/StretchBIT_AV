"""Guard против подмены metric/methodology ради прохождения порога памяти."""
import copy

import pytest

from dev_tools.benchmarks.native_optimization_report import compare


def series(incremental):
    implementations = dict.fromkeys(("bench/native_cpp.py", "analyzer/native_model.py",
        "analyzer/native_normalize.py", "analyzer/native_pcode.py", "analyzer/native_correlate.py",
        "analyzer/rizin.py", "analyzer/native_profile.py"), "same")
    return {"status": "complete", "implementation": implementations, "repeats": 20, "warmups": 3,
            "functions": 144, "facts": 67216, "cases": [{"comparisons": {"full": True}}],
            "trials": [{"cpp": {"ipc_and_client_ms": 1}}], "ipc": {}, "performance": {
                name: {"incremental_private_peak_bytes": {"median": value},
                       "matrix_core_ms": {"median": 1},
                       "aggregate_private_peak_bytes": {"median": 1}}
                for name, value in (("python", 100), ("cpp", incremental))}}


@pytest.mark.parametrize("value,passed", [(110, True), (110.1, False), (112.54, False), (95, True)])
def test_gate_uses_incremental_not_absolute(value, passed):
    result = compare(series(112.54), series(value))
    assert result["gate_passed"] is passed
    assert result["gate_metric"] == "incremental_private_peak_bytes"


def test_changed_benchmark_cannot_be_declared_comparable():
    before = series(112.54)
    after = copy.deepcopy(before)
    after["implementation"]["bench/native_cpp.py"] = "changed"
    with pytest.raises(ValueError, match="методика"):
        compare(before, after)
