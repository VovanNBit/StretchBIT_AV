"""Conservative structural constraints. Differences are not automatically errors."""
from __future__ import annotations

from analyzer.native_model import canonical
from analyzer.native_normalize import Artifact, integer


def correlate(importer):
    i, m, revision = importer, importer.model, importer.revision
    evidence = i.evidence(Artifact("observer", "", b"native-correlation-v1", producer="native-observer-v1"))

    def claims(subject, predicate, channel=None):
        return [(fid, c.value) for fid, c in m.claims(subject, predicate, revision)
                if channel is None or m.facts[fid].channel == channel]

    def one(subject, predicate, channel=None):
        items = claims(subject, predicate, channel)
        values = {canonical(value): value for _, value in items}
        return next(iter(values.values())) if len(values) == 1 else None

    def derived(subject, predicate, value, facts, rule):
        return i.emit(subject, predicate, value, evidence, confidence="derived",
                      basis=tuple(sorted(set([rule, *facts]))))

    def issue(code, subjects, facts, message, *, kind="contradiction", severity="warning"):
        m.issue(code, subjects, revision=revision, facts=facts, message=message, kind=kind, severity=severity)

    def link(left, right, relation, facts):
        key = m.entity("correlation", i.function, {"left": left, "right": right, "relation": relation})
        derived(key, "relation", {"left": left, "right": right, "relation": relation,
                                   "semantic_equivalence": None}, facts, "structural-correspondence-only")

    instruction_ranges = []
    for address, instruction in sorted(i.instructions.items()):
        size = integer(one(instruction, "size", "aoj"))
        raw = one(instruction, "bytes", "aoj")
        proof = [fid for fid, _ in claims(instruction, "size") + claims(instruction, "bytes")]
        if size is not None and size > 0:
            instruction_ranges.append((address, address + size, instruction, proof))
            if isinstance(raw, str):
                try:
                    byte_count = len(bytes.fromhex(raw))
                    if byte_count != size:
                        issue("instruction-length-disagreement", [instruction], proof,
                              "aoj size does not match byte count", severity="error")
                except ValueError:
                    issue("instruction-bytes-invalid", [instruction], proof,
                          "aoj bytes are not a hexadecimal byte sequence", kind="incomplete")
    for start, block in sorted(i.blocks.items()):
        span = one(block, "range", "afbj")
        if not span or span["end_exclusive"] is None:
            continue
        end = span["end_exclusive"]
        members = [(a, b, ins, proof) for a, b, ins, proof in instruction_ranges if start <= a < end]
        proof = [fid for fid, _ in claims(block, "range")]
        derived(block, "instructions", [x[2] for x in members],
                proof + [p for x in members for p in x[3]], "address-membership-not-reachability")
        for _a, b, ins, iproof in members:
            if b > end:
                issue("instruction-crosses-block-end", [block, ins], proof + iproof,
                      "Instruction extends past the Rizin byte range", severity="error")
        reported = integer(one(block, "instruction_count", "afbj"))
        if members and reported is not None and len(members) != reported:
            issue("block-instruction-count-disagreement", [block], proof, "afbj and observed aoj counts differ")
    entities = list(m.entities.values())
    pcode_blocks = {e.id for e in entities if e.kind == "block" and e.scope == i.function
                    and isinstance(e.anchor, dict) and e.anchor.get("dialect") == "ghidra-optimized-ssa"}
    for entity in entities:
        if entity.kind == "pcode-op" and entity.scope in pcode_blocks:
            address = integer(one(entity.id, "machine_address", "pdgx"))
            instruction = i.instructions.get(address)
            if instruction:
                link(entity.id, instruction, "machine-address",
                     [fid for fid, _ in claims(entity.id, "machine_address") + claims(instruction, "bytes")])
            elif address is not None:
                issue("pcode-address-not-in-rizin-sample", [entity.id], [
                    fid for fid, _ in claims(entity.id, "machine_address")],
                    "P-code may include transformed/tail-call code outside the sampled Rizin body",
                    kind="discrepancy", severity="info")
        if entity.kind == "edge" and entity.scope == i.function:
            relation = one(entity.id, "relation", "afbj")
            if relation:
                target = relation["target_address"]
                for start, end, instruction, proof in instruction_ranges:
                    if start < target < end:
                        issue("edge-into-instruction", [entity.id, instruction], proof + [
                            fid for fid, _ in claims(entity.id, "relation")],
                            "CFG target is inside a decoded instruction", severity="error")
        if entity.kind == "block" and entity.scope == i.function:
            code_ranges = one(entity.id, "code_ranges", "pdgx")
            if isinstance(code_ranges, list):
                for _address, block in sorted(i.blocks.items()):
                    interval = one(block, "range", "afbj")
                    if not interval or interval.get("end_exclusive") is None:
                        continue
                    common = [a for a in i.instructions if any(
                        r["space"] == "ram" and r["first"] is not None and r["last_instruction_address"] is not None
                        and r["first"] <= a <= r["last_instruction_address"] for r in code_ranges)
                        and interval["start"] <= a < interval["end_exclusive"]]
                    if common:
                        link(entity.id, block, "shared-instruction-addresses", [
                            fid for fid, _ in claims(entity.id, "code_ranges") + claims(block, "range")])
        if entity.kind == "text-span" and entity.scope == i.function:
            address = integer(one(entity.id, "machine_address", "pdgj"))
            if address in i.instructions:
                link(entity.id, i.instructions[address], "code-annotation-address", [
                    fid for fid, _ in claims(entity.id, "machine_address")])

    # Register-name and SLEIGH-register-offset spaces are not interchangeable.
    # Candidate variable links use names or canonical stack offsets, never hard-coded x86 register offsets.
    for left in i.rizin_variables:
        lname, location = one(left, "name", "afvlj"), one(left, "storage", "afvlj")
        for right in i.pcode_variables:
            rname, rlocation = one(right, "name", "pdgx"), one(right, "storage", "pdgx")
            same_stack = (isinstance(location, dict) and location.get("type") == "stack"
                          and isinstance(rlocation, dict) and rlocation.get("space") == "stack"
                          and location.get("stack") is not None and location.get("stack") == rlocation.get("offset"))
            if same_stack or (isinstance(lname, str) and lname == rname):
                link(left, right, "stack-location-candidate" if same_stack else "variable-name-candidate",
                     [fid for subject in (left, right)
                      for fid, _ in claims(subject, "storage") + claims(subject, "name")])
    sizes = claims(i.function, "reported_size_bytes")
    entries = claims(i.function, "entry") + claims(i.function, "requested_entry")
    if len({value for _, value in entries if isinstance(value, int)}) > 1:
        issue("function-entry-disagreement", [i.function], [fid for fid, _ in entries],
              "Tool entry addresses disagree with the observation context", severity="error")
    bits = claims(i.function, "bits")
    if m.context.bits is not None and any(
            isinstance(value, int) and value != m.context.bits for _, value in bits):
        issue("architecture-bits-disagreement", [i.function], [fid for fid, _ in bits],
              "Reported function bits differ from image context", severity="error")
    if len({canonical(value) for _, value in sizes if value is not None}) > 1:
        issue("function-extent-disagreement", [i.function], [fid for fid, _ in sizes],
              "Rizin and decompiler reported sizes differ; transformed code is not automatically wrong",
              kind="discrepancy", severity="info")
    signature = one(i.function, "prototype.rizin", "afsj")
    if isinstance(signature, dict):
        for argument in signature["arguments"]:
            for variable in i.rizin_variables:
                if argument["name"] != one(variable, "name", "afvlj"):
                    continue
                loc = one(variable, "storage", "afvlj")
                cc_loc = argument["reported_cc_location"]
                if isinstance(loc, dict) and loc.get("type") == "reg" and cc_loc and loc.get("reg") != cc_loc:
                    issue("argument-location-disagreement", [i.function, variable], [
                        fid for fid, _ in claims(variable, "storage") + claims(i.function, "prototype.rizin")],
                        "afsj CC location differs from afvlj register storage; no ABI winner selected",
                        kind="discrepancy")
    m.detect_claim_conflicts(revision)
