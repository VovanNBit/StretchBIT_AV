"""Read-only import of Rizin JSON and decompiler annotations; no engine dependency."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from analyzer.native_model import Evidence, ObservationModel, canonical, unknown


@dataclass(frozen=True)
class Artifact:
    channel: str
    command: str
    raw: bytes
    locator: str = ""
    complete: bool = True
    producer: str = "unspecified"


class FunctionImporter:
    def __init__(self, model: ObservationModel, address: int, *, revision: str = "r0"):
        self.model, self.address, self.revision = model, address, revision
        self.function = model.entity("function", "image", {"address": address, "space": "image-va"})
        self.instructions: dict[int, str] = {}
        self.blocks: dict[int, str] = {}
        self.rizin_variables: list[str] = []
        self.pcode_variables: list[str] = []
        self.artifacts: list[Artifact] = []

    def emit(self, subject: str, predicate: str, value, evidence: Evidence, *,
             confidence="reported", basis=("field-preserved",)) -> str:
        return self.model.observe(subject, predicate, value, evidence, confidence=confidence,
                                  basis=basis, revision=self.revision)

    def evidence(self, artifact: Artifact, selector: str = "") -> Evidence:
        source = self.model.source(artifact.channel, hashlib.sha256(artifact.raw).hexdigest(),
                                   locator=artifact.locator, command=artifact.command, producer=artifact.producer)
        return Evidence(source, selector)

    def problem(self, code: str, evidence: Evidence, message: str, *, subject: str | None = None,
                kind="incomplete", severity="warning"):
        subject = subject or self.function
        fact = self.emit(subject, "import." + code, unknown(message), evidence,
                         confidence="unknown", basis=("import-limitation",))
        self.model.issue(code, [subject], revision=self.revision, message=message, facts=[fact],
                         kind=kind, severity=severity)

    def type_text(self, text: str | None, evidence: Evidence) -> str | dict:
        if not text:
            return unknown("type spelling unavailable")
        description = {"format": "c-spelling", "spelling": text,
                       "size_bytes": None, "alignment_bytes": None}
        key = self.model.entity("type", "rizin-types", description)
        self.emit(key, "description", description, evidence, confidence="inferred",
                  basis=("rizin-type-spelling-not-layout-proof",))
        return key

    def import_artifact(self, artifact: Artifact):
        self.artifacts.append(artifact)
        evidence = self.evidence(artifact)
        self.emit(self.function, "availability." + artifact.channel,
                  {"complete": artifact.complete}, evidence, basis=("artifact-envelope",))
        if not artifact.complete:
            self.problem("partial-artifact", evidence, "Partial artifact is not treated as complete data")
            return
        if len(artifact.raw) > 16 * 1024 * 1024:
            self.problem("artifact-limit", evidence, "Artifact exceeds 16 MiB")
            return
        try:
            if artifact.channel == "pdgx":
                from analyzer.native_pcode import import_pdgx
                import_pdgx(self, artifact)
                return
            value = json.loads(artifact.raw, parse_constant=lambda x: (_ for _ in ()).throw(
                ValueError(f"Non-finite JSON value: {x}")))
            work, count = [(value, 0)], 0
            while work:
                node, depth = work.pop()
                count += 1
                if depth > 128 or count > 300000:
                    raise ValueError("JSON structure budget exceeded")
                if isinstance(node, dict):
                    work.extend((x, depth + 1) for x in node.values())
                elif isinstance(node, list):
                    work.extend((x, depth + 1) for x in node)
            handlers = {"afij": self.info, "afbj": self.cfg, "aoj": self.instructions_json,
                        "afvlj": self.variables, "afsj": self.signature, "afxj": self.xrefs,
                        "pdgj": self.annotations}
            if artifact.channel not in handlers:
                self.problem("unsupported-artifact", evidence, artifact.channel)
            else:
                handlers[artifact.channel](value, artifact)
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            self.problem("invalid-artifact", evidence, f"{artifact.channel}: {type(exc).__name__}: {exc}")

    def info(self, value, artifact):
        if not isinstance(value, list):
            raise ValueError("afij must be an array")
        for index, row in enumerate(value):
            if not isinstance(row, dict):
                raise ValueError("Expected afij object")
            evidence = self.evidence(artifact, f"/{index}")
            for key, target in (("offset", "entry"), ("name", "name"), ("bits", "bits"),
                                ("size", "reported_size_bytes"), ("stackframe", "stackframe_bytes"),
                                ("calltype", "calling_convention"), ("noreturn", "noreturn")):
                if key in row:
                    self.emit(self.function, target, row[key], evidence, confidence="inferred")
            if row.get("offset") not in (None, self.address):
                self.problem("entry-mismatch", evidence, "afij entry differs from requested function",
                             kind="contradiction", severity="error")
            for key in ("callrefs", "codexrefs", "datarefs", "dataxrefs"):
                if isinstance(row.get(key), list):
                    if all(isinstance(x, dict) for x in row[key]):
                        self.xrefs(row[key], artifact, selector=f"/{index}/{key}")
                    else:
                        self.emit(self.function, "reference_targets." + key, row[key], evidence,
                                  confidence="inferred", basis=("reference-targets-without-invented-origin",))

    def cfg(self, value, artifact):
        if not isinstance(value, list):
            raise ValueError("afbj must be an array")
        for index, row in enumerate(value):
            if not isinstance(row, dict):
                raise ValueError("Expected afbj object")
            evidence = self.evidence(artifact, f"/{index}")
            address, size = integer(row.get("addr")), integer(row.get("size"))
            if address is None:
                self.problem("block-address-unknown", evidence, "No afbj block address")
                continue
            block = self.model.entity("block", self.function, {"dialect": "rizin-cfg", "start": address})
            self.blocks[address] = block
            interval = {"space": "image-va", "start": address,
                        "end_exclusive": address + size if size is not None and size >= 0 else None,
                        "unit": "byte"}
            self.emit(block, "range", interval, evidence, confidence="inferred")
            self.emit(block, "owner", self.function, evidence)
            self.emit(block, "instruction_count", row.get("ninstr", unknown("not reported")), evidence)
            if size is not None and size <= 0:
                self.problem("invalid-block-size", evidence, "Non-positive block size", subject=block,
                             kind="contradiction", severity="error")
            for label in ("jump", "fail"):
                target = integer(row.get(label))
                if target is not None and target not in (-1, 2**64 - 1):
                    edge = self.model.entity("edge", self.function,
                                             {"dialect": "rizin-cfg", "from": address, "to": target, "label": label})
                    self.emit(edge, "relation", {"source": block, "target_address": target, "label": label},
                              evidence, confidence="inferred")
            switch = row.get("switch_op") or row.get("switchop")
            if switch:
                self.emit(block, "switch", switch, evidence, confidence="inferred")
                if isinstance(switch, dict):
                    for case in switch.get("cases", []):
                        if not isinstance(case, dict) or integer(case.get("jump")) is None:
                            self.problem("switch-target-unknown", evidence, "Switch case has no target", subject=block)
                            continue
                        description = {"dialect": "rizin-cfg", "from": address,
                                       "to": integer(case["jump"]), "case_value": case.get("value")}
                        edge = self.model.entity("edge", self.function, description)
                        self.emit(edge, "relation", {"source": block, "target_address": description["to"],
                                                    "label": "switch-case", "case_value": case.get("value")},
                                  evidence, confidence="inferred")

    def instructions_json(self, value, artifact):
        if not isinstance(value, list):
            raise ValueError("aoj must be an array")
        for index, row in enumerate(value):
            if not isinstance(row, dict):
                raise ValueError("Expected aoj object")
            evidence = self.evidence(artifact, f"/{index}")
            address = integer(row.get("addr"))
            if address is None:
                self.problem("instruction-address-unknown", evidence, "No aoj instruction address")
                continue
            instruction = self.model.entity("instruction", "image", {"space": "image-va", "address": address})
            self.instructions[address] = instruction
            for field in ("size", "bytes", "mnemonic", "opcode", "type", "opex", "jump", "fail"):
                if field in row:
                    self.emit(instruction, field, row[field], evidence, basis=("aoj-field-preserved",))
            self.emit(instruction, "observed_in", self.function, evidence,
                      basis=("aoj-function-context",))
            for dialect, field, phase in (
                    ("rzil", "rzil", "instruction-effects"), ("esil", "esil", "instruction-effects")):
                ir = self.model.entity("ir", instruction, {"dialect": dialect, "phase": phase})
                ast = row.get(field)
                unavailable = ast in (None, "") or (
                    isinstance(ast, dict) and ast.get("opcode") in ("empty", "unimplemented"))
                self.emit(ir, "representation", {
                    "dialect": dialect, "phase": phase,
                    "ast": unknown("lifter unavailable; NOT a no-op") if unavailable else ast,
                    "semantics_verified": False,
                }, evidence, confidence="unknown" if unavailable else "reported",
                    basis=("separate-ir-dialects", "no-cross-ir-equivalence-assumed"))
                self.emit(instruction, dialect, ir, evidence)
            if "stackptr" in row:
                self.emit(instruction, "rizin_stack_metadata",
                          {"operation": row.get("stack"), "raw_stackptr": row["stackptr"],
                           "sp_delta": None}, evidence, confidence="inferred",
                          basis=("rizin-stackptr-is-not-assumed-to-be-sp-delta",))

    def variables(self, value, artifact):
        if not isinstance(value, dict):
            raise ValueError("afvlj must be an object")
        duplicates = {}
        for category, rows in sorted(value.items()):
            if not isinstance(rows, list):
                continue
            if not all(isinstance(row, dict) for row in rows):
                raise ValueError("Expected afvlj variable objects")
            for index, row in sorted(enumerate(rows), key=lambda x: canonical(
                    [x[1].get("storage"), x[1].get("arg"), x[1].get("name")])):
                evidence = self.evidence(artifact, f"/{category}/{index}")
                storage = row.get("storage") or unknown("variable storage not reported")
                identity = canonical([storage, row.get("arg")])
                duplicate = duplicates.get(identity, 0)
                duplicates[identity] = duplicate + 1
                anchor = {"dialect": "rizin", "storage": storage, "argument": row.get("arg"),
                          "duplicate": duplicate}
                variable = self.model.entity("variable", self.function, anchor)
                self.rizin_variables.append(variable)
                self.emit(variable, "storage", storage, evidence, confidence="inferred")
                self.emit(variable, "name", row.get("name", unknown("no name")), evidence, confidence="inferred")
                self.emit(variable, "argument", row.get("arg", unknown("not reported")),
                          evidence, confidence="inferred")
                self.emit(variable, "type", self.type_text(row.get("type"), evidence), evidence, confidence="inferred")
                self.emit(variable, "owner", self.function, evidence)

    def signature(self, value, artifact):
        if not isinstance(value, dict):
            raise ValueError("afsj must be an object")
        evidence = self.evidence(artifact)
        if not isinstance(value.get("args", []), list) or not all(isinstance(a, dict) for a in value.get("args", [])):
            raise ValueError("Expected afsj argument objects")
        self.emit(self.function, "prototype.rizin", {
            "return_type": self.type_text(value.get("ret"), evidence),
            "calling_convention": value.get("cc"),
            "arguments": [{"name": a.get("name"), "type": self.type_text(a.get("type"), evidence),
                           "reported_cc_location": a.get("cc")} for a in value.get("args", [])],
            "variadic": None,
        }, evidence, confidence="inferred", basis=("afsj-is-not-an-abi-proof",))

    def xrefs(self, value, artifact, selector=""):
        if not isinstance(value, list):
            raise ValueError("xrefs must be an array")
        for index, row in enumerate(value):
            if not isinstance(row, dict):
                raise ValueError("Expected xref objects")
            evidence = self.evidence(artifact, f"{selector}/{index}")
            start, end = integer(row.get("from")), integer(row.get("to"))
            if start is None or end is None:
                self.problem("xref-endpoint-unknown", evidence, "Unresolved xref endpoints")
                continue
            description = {"from": start, "to": end, "kind": row.get("type"), "space": "image-va"}
            xref = self.model.entity("xref", "image", description)
            self.emit(xref, "relation", description, evidence, confidence="inferred")

    def annotations(self, value, artifact):
        if not isinstance(value, dict):
            raise ValueError("pdgj must be an object")
        evidence = self.evidence(artifact)
        if value.get("errors"):
            self.problem("decompiler-errors", evidence, canonical(value["errors"]))
        code = value.get("code")
        if not isinstance(code, str):
            self.problem("code-unavailable", evidence, "pdgj code unavailable")
            return
        # Rizin annotations index UTF-8 bytes, not Python Unicode code points.
        self.emit(self.function, "code.utf8_sha256", hashlib.sha256(code.encode()).hexdigest(), evidence)
        length = len(code.encode())
        for index, row in enumerate(value.get("annotations", [])):
            if not isinstance(row, dict):
                raise ValueError("Expected annotation object")
            evidence = self.evidence(artifact, f"/annotations/{index}")
            start, end = integer(row.get("start")), integer(row.get("end"))
            if start is None or end is None or not 0 <= start <= end <= length:
                self.problem("annotation-range-invalid", evidence, "Invalid UTF-8 byte span",
                             kind="contradiction", severity="error")
                continue
            try:
                code.encode()[:start].decode("utf-8")
                code.encode()[:end].decode("utf-8")
            except UnicodeDecodeError:
                self.problem("annotation-range-invalid", evidence, "Span splits a UTF-8 code point",
                             kind="contradiction", severity="error")
                continue
            span = self.model.entity("text-span", self.function,
                                    {"start_byte": start, "end_byte": end, "kind": row.get("type")})
            self.emit(span, "annotation", {k: v for k, v in row.items() if k != "offset"}, evidence)
            if "offset" in row:
                self.emit(span, "machine_address", integer(row["offset"]), evidence,
                          basis=("pdgj-location-not-semantic-equivalence",))


def integer(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16 if value.lower().startswith(("0x", "-0x")) else 10)
        except ValueError:
            return None
    return None


def normalize_function(context, address: int, artifacts: list[Artifact], *,
                       model: ObservationModel | None = None, revision: str = "r0") -> ObservationModel:
    if model is not None and model.context != context:
        raise ValueError("Cannot merge different image contexts")
    model = model if model is not None else ObservationModel(context)
    importer = FunctionImporter(model, address, revision=revision)
    inventory = Artifact("observer-input", "", canonical({
        "function_address": address, "available_channels": sorted({a.channel for a in artifacts}),
    }).encode(), producer="native-observer-v1")
    evidence = importer.evidence(inventory)
    importer.emit(importer.function, "requested_entry", address, evidence,
                  basis=("observation-input-not-engine-proof",))
    for channel in ("afbj", "aoj", "pdgj", "pdgx"):
        if not any(a.channel == channel for a in artifacts):
            importer.emit(importer.function, "availability." + channel, unknown("not collected"), evidence,
                          confidence="unknown", basis=("missing-input-not-negative-evidence",))
    channels = ("afij", "afbj", "aoj", "afvlj", "afsj", "afxj", "pdgj", "pdgx")
    priority = {name: index for index, name in enumerate(channels)}
    for artifact in sorted(artifacts, key=lambda a: (priority.get(a.channel, 99), a.command, a.locator)):
        importer.import_artifact(artifact)
    from analyzer.native_correlate import correlate
    correlate(importer)
    return model
