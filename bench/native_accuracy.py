"""Начальные независимые evaluators; unknown/unsupported остаются в знаменателях."""
from __future__ import annotations

import re


def set_score(expected, predicted):
    expected, predicted = set(expected), set(predicted)
    tp = len(expected & predicted)
    return {"true_positive": tp, "false_positive": len(predicted - expected),
            "false_negative": len(expected - predicted),
            "precision": tp / len(predicted) if predicted else None,
            "recall": tp / len(expected) if expected else None,
            "empty_agreement": not expected and not predicted}


def scalar_score(expected, predicted):
    correct = wrong = unknown = 0
    for key, value in expected.items():
        if key not in predicted or predicted[key] is None:
            unknown += 1
        elif predicted[key] == value:
            correct += 1
        else:
            wrong += 1
    total = len(expected)
    return {"expected": total, "correct": correct, "incorrect": wrong, "unknown": unknown,
            "accuracy": correct / total if total else None,
            "coverage": (correct + wrong) / total if total else None}


def canonical_type(text):
    if not isinstance(text, str):
        return None
    text = re.sub(r"\s+", " ", text.strip()).replace(" *", "*")
    aliases = {"int": "int32", "unsigned int": "uint32", "unsigned": "uint32", "double": "float64",
               "float": "float32", "long long": "int64", "unsigned long long": "uint64",
               "int32_t": "int32", "uint32_t": "uint32", "int64_t": "int64", "uint64_t": "uint64",
               "unsigned char": "uint8"}
    for source in sorted(aliases, key=len, reverse=True):
        text = re.sub(rf"\b{re.escape(source)}\b", aliases[source], text)
    pattern = r"(const )?(void|int32|uint32|int64|uint64|uint8|float32|float64|struct Record)\**"
    return text if re.fullmatch(pattern, text) else None


def decoder_rows(model, channel, revision="r0"):
    result = {}
    for fact in model["facts"]:
        if fact["channel"] != channel or fact["predicate"] != "decoder.instruction":
            continue
        for version in fact["history"]:
            if version["revision"] == revision:
                # Do not silently select conflicting claims.
                values = [c["value"] for c in version["claims"]]
                if len(values) == 1:
                    result[values[0]["address"]] = values[0]
    return result


def decoder_fixture_score(oracle, rows, base=4096):
    offset, expected, mnemonics = 0, {}, {}
    aliases = {"jz": "je", "jnz": "jne", "sal": "shl", "retn": "ret"}
    for length in oracle["lengths"]:
        expected[base + offset] = length
        n = len(expected) - 1
        if n < len(oracle.get("mnemonics", [])):
            text = oracle["mnemonics"][n]
            mnemonics[base + offset] = aliases.get(text, text)
        offset += length
    decoded = {pc: row for pc, row in rows.items() if row.get("state") == "decoded"}
    boundaries = set_score(expected, decoded)
    lengths = scalar_score(expected, {pc: row["length"] for pc, row in decoded.items()})
    edges = set()
    for pc, row in decoded.items():
        flow = row.get("flow")
        target = row.get("branch_target")
        if flow in {"conditional-branch", "unconditional-branch"} and target is not None:
            edges.add((pc - base, target - base))
        following = pc + row["length"]
        if flow not in {"return", "unconditional-branch"} and following in decoded:
            edges.add((pc - base, following - base))
    expected_edges = [tuple(e) for e in oracle.get("cfg_edges", [])]
    return {"instruction_boundaries": boundaries, "instruction_lengths": lengths,
            "mnemonics": scalar_score(mnemonics, {
                pc: aliases.get(row.get("mnemonic"), row.get("mnemonic")) for pc, row in decoded.items()}),
            "cfg": set_score(expected_edges, edges) if "cfg_edges" in oracle else None,
            "scope": "manually annotated finite fixture, not arbitrary-binary accuracy"}
