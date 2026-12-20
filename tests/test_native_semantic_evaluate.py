"""Проверки оценщика отдельно от C++-анализа и от source contracts корпуса."""
from dev_tools.benchmarks.native_semantic_evaluate import VIEWS, mismatch_symptom, score_views


def test_alignment_does_not_compare_split_words_to_source_parameter_positions():
    types = {v: {"f:return": "int32", "f:arg0": "int32", "f:arg1": "int32"} for v in VIEWS}
    counts = {v: {"f": 3} for v in VIEWS}
    scores = score_views({"f:return": "int32", "f:arg0": "float64", "f:arg1": "int32"},
                        {"f": 2}, types, counts)
    for view in VIEWS:
        assert scores[view]["types"]["correct"] == 2  # Историческая политика сохранена.
        assert scores[view]["aligned_types"]["correct"] == 1
        assert scores[view]["aligned_types"]["unknown"] == 2
        assert scores[view]["aligned_types"]["expected"] == 3


def test_symptoms_are_distinct_and_do_not_claim_root_causes():
    assert mismatch_symptom("uint32", "int32") == "signedness"
    assert mismatch_symptom("int32", "int64") == "integer_width_or_class"
    assert mismatch_symptom("const struct Packet*", "int64") == "aggregate_or_pointee"
    assert mismatch_symptom("fnptr(int32)->int32", None) == "callback_signature"


def test_independent_abi_position_does_not_require_guessing_source_arity():
    types = {v: {"f:return": "int32", "f:arg0": "float64"} for v in VIEWS}
    counts = {v: {"f": None} for v in VIEWS}
    scores = score_views({"f:return": "int32", "f:arg0": "float64"}, {"f": 1},
                        types, counts, {"constraints": {"f:arg0"}})
    assert scores["constraints"]["aligned_types"]["unknown"] == 1
    assert scores["constraints"]["evidence_aligned_types"]["correct"] == 2
    assert scores["ghidra"]["evidence_aligned_types"]["unknown"] == 1
