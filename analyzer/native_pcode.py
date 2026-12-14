"""rz-ghidra pdgx adapter. Optimized SSA is NOT instruction-level RzIL.

Schema details verified against ghidra 3e5d774 (rz-ghidra v0.9.0):
blockedge lists incoming edges; rev is an outgoing-slot index, not a direction.
Only dump-local maps use ref/index/uniq/symref. None becomes an object identity.
"""
from __future__ import annotations

from collections import defaultdict
import xml.etree.ElementTree as ET

from analyzer.native_model import canonical, unknown
from analyzer.native_normalize import integer

DIALECT = "ghidra-optimized-ssa"
# Names only, no evaluation or lowering. Unknown opcode numbers remain unknown.
OP_NAMES = {
    1: "COPY", 2: "LOAD", 3: "STORE", 4: "BRANCH", 5: "CBRANCH", 6: "BRANCHIND",
    7: "CALL", 8: "CALLIND", 9: "CALLOTHER", 10: "RETURN", 60: "MULTIEQUAL",
    61: "INDIRECT", 62: "PIECE", 63: "SUBPIECE", 64: "CAST", 65: "PTRADD", 66: "PTRSUB",
}


def storage(element: ET.Element | None, bits: int | None) -> dict:
    if element is None:
        return unknown("storage unavailable")
    space = element.get("space")
    offset = integer(element.get("offset"))
    if space == "stack" and offset is not None and bits in (32, 64):
        offset = offset - (1 << bits) if offset >= (1 << (bits - 1)) else offset
    return {"space": space, "offset": None if space == "unique" else offset,
            "size_bytes": integer(element.get("size")),
            "basis": "function-entry-sp" if space == "stack" else None}


def ranges(element: ET.Element | None) -> list[dict]:
    if element is None:
        return []
    return sorted([{"space": r.get("space"), "first": integer(r.get("first")),
                    "last_instruction_address": integer(r.get("last"))} for r in element.findall("range")],
                  key=canonical)


def _xml(raw: bytes) -> ET.Element:
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("DTD/entities are not allowed in observation XML")
    root = ET.fromstring(raw)
    work = [(root, 0)]
    count = 0
    while work:
        element, depth = work.pop()
        count += 1
        if count > 150000 or depth > 128:
            raise ValueError("pdgx XML budget exceeded")
        work.extend((child, depth + 1) for child in element)
    return root


def import_pdgx(importer, artifact):
    p = PcodeImporter(importer, artifact)
    try:
        root = _xml(artifact.raw)
    except ET.ParseError as exc:
        raise ValueError(f"pdgx XML: {exc}") from exc
    function = root.find("./function/function")
    if function is None:
        raise ValueError("pdgx has no result/function/function")
    p.run(function)


class PcodeImporter:
    def __init__(self, importer, artifact):
        self.i, self.a, self.m = importer, artifact, importer.model
        self.block_ids = {}
        self.op_ids = {}
        self.var_ids = {}
        self.symbol_ids = {}
        self.paths = {}
        self.locations = {}
        self.value_locations = {}

    def evidence(self, selector):
        return self.i.evidence(self.a, selector)

    def emit(self, subject, predicate, value, selector, *, confidence="inferred", basis=("pdgx-field-preserved",)):
        if not selector.startswith("/result"):
            selector = self.locations.get(subject, selector) + "::" + predicate
        return self.i.emit(subject, predicate, value, self.evidence(selector),
                           confidence=confidence, basis=basis)

    def type(self, parent, selector):
        element = (next((e for e in parent if e.tag in ("type", "typeref", "void")), None)
                   if parent is not None else None)
        if element is None:
            return unknown("pdgx type unavailable")

        def description(el):
            attrs = {}
            for name in ("name", "metatype", "space", "size", "arraysize", "offset", "align"):
                if name in el.attrib:
                    attrs[name] = (integer(el.get(name)) if name in ("size", "arraysize", "offset", "align")
                                   else el.get(name))
            return {"encoding": el.tag, "attributes": attrs, "children": [
                description(c) for c in el if c.tag in ("type", "typeref", "field", "addr", "void")],
                "unparsed_child_tags": sorted({c.tag for c in el
                                               if c.tag not in ("type", "typeref", "field", "addr", "void")})}

        value = {"format": "ghidra-type", "description": description(element),
                 "size_bytes": integer(element.get("size")),
                 "alignment_bytes": integer(element.get("align"))}
        key = self.m.entity("type", "ghidra-types", value)
        self.emit(key, "description", value, self.paths.get(id(element), selector),
                  basis=("type-ids-are-not-type-layouts",))
        return key

    def run(self, function):
        fn = self.i.function
        work = [(function, "/result/function[0]/function[0]")]
        while work:
            element, path = work.pop()
            self.paths[id(element)] = path
            counts = defaultdict(int)
            for child in element:
                index = counts[child.tag]
                counts[child.tag] += 1
                work.append((child, f"{path}/{child.tag}[{index}]"))
        self.locations[fn] = self.paths[id(function)]
        self.emit(fn, "name", function.get("name", unknown("no function name")), "/function")
        address = function.find("addr")
        self.emit(fn, "entry", integer(address.get("offset")) if address is not None else unknown("no entry"),
                  "/function/addr")
        self.emit(fn, "reported_size_bytes", integer(function.get("size")), "/function")
        ast = function.find("ast")
        if ast is None:
            self.i.problem("pcode-unavailable", self.evidence("/function"), "No optimized SSA AST")
            return
        blocks = list(ast.findall("block"))

        def shape(block):
            sequence = [(op.get("code"), op.find("seqnum").get("offset") if op.find("seqnum") is not None else None)
                        for op in block.findall("op")]
            return canonical([ranges(block.find("rangelist")), sequence])

        duplicate = defaultdict(int)
        operations = []
        for block in sorted(blocks, key=shape):
            span = ranges(block.find("rangelist"))
            shape_key = shape(block)
            ordinal = duplicate[shape_key]
            duplicate[shape_key] += 1
            anchor = {"dialect": DIALECT, "ranges": span, "shape": shape_key, "duplicate": ordinal}
            bid = self.m.entity("block", fn, anchor)
            self.locations[bid] = self.paths[id(block)]
            self.block_ids[block.get("index")] = bid
            self.emit(bid, "code_ranges", span, "/ast/block")
            self.emit(bid, "owner", fn, "/ast/block")
            if not span or ordinal:
                self.i.problem("pcode-block-identity-ambiguous", self.evidence(self.paths[id(block)]),
                               "No unique address/shape anchor; identity is structural-occurrence-local",
                               subject=bid)
            sequence_counts = defaultdict(int)
            for op in block.findall("op"):
                seq = op.find("seqnum")
                machine = integer(seq.get("offset")) if seq is not None else None
                position = sequence_counts[machine]
                sequence_counts[machine] += 1
                oid = self.m.entity("pcode-op", bid, {"machine_address": machine, "ordinal": position})
                self.locations[oid] = self.paths[id(op)]
                if seq is not None:
                    self.op_ids[seq.get("uniq")] = oid
                operations.append((oid, op, machine))
                self.emit(oid, "block", bid, "/ast/block/op")
                self.emit(oid, "machine_address", machine, "/ast/block/op/seqnum")
                self.emit(oid, "dialect", {"name": DIALECT, "phase": "optimized-ssa", "semantics_verified": False},
                          "/ast/block/op", basis=("no-rzil-pcode-equivalence-assumed",))
        self._values(ast, operations)
        for oid, op, machine in operations:
            operands = [e for e in op if e.tag != "seqnum"]
            values = [self._operand(e, self.paths[id(op)] + f"/operand[{index}]") for index, e in enumerate(operands)]
            number = integer(op.get("code"))
            self.emit(oid, "operation", {"opcode_number": number, "opcode_name": OP_NAMES.get(number),
                                       "output": values[0] if values else unknown("no output slot"),
                                       "inputs": values[1:]}, "/ast/block/op")
            if number == 7 and len(values) > 1 and values[1].get("kind") == "value":
                location = self.value_locations.get(values[1]["id"], {})
                if machine is not None and location.get("space") == "ram" and location.get("offset") is not None:
                    description = {"from": machine, "to": location["offset"], "kind": "CALL", "space": "image-va"}
                    xref = self.m.entity("xref", "image", description)
                    self.emit(xref, "relation", description, self.paths[id(op)],
                              basis=("explicit-pcode-call-address-only",))
        for group in ast.findall("blockedge"):
            target = self.block_ids.get(group.get("index"))
            for edge in group.findall("edge"):
                source = self.block_ids.get(edge.get("end"))
                if source is None or target is None:
                    self.i.problem("pcode-edge-unresolved", self.evidence("/ast/blockedge"),
                                   "Incoming edge refers to a missing block")
                    continue
                slot = integer(edge.get("rev"))
                eid = self.m.entity("edge", fn, {"dialect": DIALECT, "source": source, "target": target, "slot": slot})
                self.locations[eid] = self.paths[id(edge)]
                self.emit(eid, "relation", {"source": source, "target": target, "outgoing_slot": slot,
                                          "condition": None}, "/ast/blockedge/edge",
                          basis=("ghidra-incoming-edge-reverse-slot-schema",))
        self._symbols(function)
        for high in function.findall("./highlist/high"):
            values = sorted({self.var_ids[e.get("ref")] for e in high.findall("addr") if e.get("ref") in self.var_ids})
            type_id = self.type(high, "/highlist/high")
            symbol = self.symbol_ids.get(high.get("symref"))
            for value in values:
                self.emit(value, "type", type_id, self.paths[id(high)])
                if symbol is not None:
                    self.emit(value, "variable", symbol, self.paths[id(high)])
        prototype = function.find("prototype")
        if prototype is not None:
            self.emit(fn, "prototype.ghidra", {
                "model": prototype.get("model"), "extrapop_bytes": integer(prototype.get("extrapop")),
                "return_type": self.type(prototype.find("returnsym"), "/prototype/returnsym"),
                "return_storage": storage(prototype.find("returnsym/addr"), self.m.context.bits),
                "variadic": None,
            }, "/prototype")
        for table in function.findall("./jumptablelist/jumptable"):
            table_address = table.find("addr")
            value = {"instruction_address": storage(table_address, self.m.context.bits),
                     "destinations": [{"space": d.get("space"), "address": integer(d.get("offset")),
                                       "label": integer(d.get("label"))} for d in table.findall("dest")]}
            self.emit(fn, "pcode.jump_table", value, self.paths[id(table)])

    def _values(self, ast, operations):
        uses = defaultdict(list)
        definitions = {}
        for oid, op, _machine in operations:
            operands = [e for e in op if e.tag != "seqnum"]
            for index, operand in enumerate(operands):
                if operand.tag == "addr" and operand.get("ref") is not None:
                    uses[operand.get("ref")].append([oid, index])
                    if index == 0:
                        definitions[operand.get("ref")] = oid
        unbound = 0
        for element in ast.findall("./varnodes/addr"):
            ref = element.get("ref")
            if ref not in uses:
                # Includes AddrSpace* constants superseded by explicit <spaceid>.
                # Do NOT guess their literal meaning or leak heap values into normalized data.
                unbound += 1
                continue
            location = storage(element, self.m.context.bits)
            if ref in definitions:
                anchor = {"definition": definitions[ref]}
            else:
                anchor = {"storage": location, "uses": sorted(uses[ref]), "input": element.get("input") == "true"}
            value = self.m.entity("pcode-value", self.i.function, {"dialect": DIALECT, **anchor})
            self.locations[value] = self.paths[id(element)]
            self.var_ids[ref] = value
            self.value_locations[value] = location
            self.emit(value, "storage", location, "/ast/varnodes/addr")
            self.emit(value, "input", element.get("input") == "true", "/ast/varnodes/addr")
        self.emit(self.i.function, "pcode.unbound_varnode_count", unbound, "/ast/varnodes",
                  basis=("unreferenced-storage-retained-in-raw-artifact-only",))

    def _operand(self, element, selector):
        if element.tag == "void":
            return {"kind": "void"}
        if element.tag == "spaceid":
            return {"kind": "address-space", "name": element.get("name")}
        if element.tag == "addr" and element.get("ref") in self.var_ids:
            return {"kind": "value", "id": self.var_ids[element.get("ref")]}
        if element.tag == "iop" and element.get("value") in self.op_ids:
            return {"kind": "operation-reference", "id": self.op_ids[element.get("value")]}
        self.i.problem("pcode-operand-unresolved", self.evidence(selector),
                       f"Unresolved {element.tag} operand; raw reference is dump-local")
        return unknown("unresolved " + element.tag + " operand")

    def _symbols(self, function):
        items = []
        for mapsym in function.findall("./localdb/scope/symbollist/mapsym"):
            symbol = mapsym.find("symbol")
            if symbol is None:
                continue
            loc = storage(mapsym.find("addr"), self.m.context.bits)
            use = [{"space": r["space"], "first": r["first"],
                    "last_inclusive": r["last_instruction_address"], "role": "symbol-usepoint-range"}
                   for r in ranges(mapsym.find("rangelist"))]
            anchor = {"dialect": DIALECT, "storage": loc, "use_ranges": use,
                      "argument": symbol.get("cat") == "0"}
            items.append((canonical(anchor), anchor, mapsym, symbol))
        duplicate = defaultdict(int)
        for sort_key, anchor, mapsym, symbol in sorted(items, key=lambda x: (x[0], x[3].get("name", ""))):
            anchor["duplicate"] = duplicate[sort_key]
            duplicate[sort_key] += 1
            variable = self.m.entity("variable", self.i.function, anchor)
            self.locations[variable] = self.paths[id(mapsym)]
            self.symbol_ids[symbol.get("id")] = variable
            self.i.pcode_variables.append(variable)
            self.emit(variable, "storage", storage(mapsym.find("addr"), self.m.context.bits), "/localdb/mapsym")
            self.emit(variable, "name", symbol.get("name", unknown("no name")), "/localdb/mapsym/symbol")
            self.emit(variable, "argument", symbol.get("cat") == "0", "/localdb/mapsym/symbol")
            self.emit(variable, "parameter_index", integer(symbol.get("index")), "/localdb/mapsym/symbol")
            self.emit(variable, "type", self.type(symbol, "/localdb/mapsym/symbol"), "/localdb/mapsym/symbol")
            self.emit(variable, "owner", self.i.function, "/localdb/mapsym")
