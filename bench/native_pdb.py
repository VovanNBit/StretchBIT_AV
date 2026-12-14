"""Ограниченный offline MSF7/CodeView reader для доверенного корпуса, не DIA/loader."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"


def u16(data, offset):
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("Truncated CodeView u16")
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    if offset < 0 or offset + 4 > len(data):
        raise ValueError("Truncated MSF/CodeView u32")
    return struct.unpack_from("<I", data, offset)[0]


def cstring(data, offset):
    end = data.find(b"\0", offset)
    if offset < 0 or end < 0:
        raise ValueError("Unterminated CodeView string")
    return data[offset:end].decode("utf-8", "strict")


def msf_streams(raw):
    if not 56 <= len(raw) <= 16 * 1024**2 or not raw.startswith(MAGIC):
        raise ValueError("Unsupported/oversized PDB")
    block_size, _, block_count, directory_size, _, block_map = struct.unpack_from("<6I", raw, 32)
    if block_size not in (512, 1024, 2048, 4096) or block_count * block_size != len(raw):
        raise ValueError("Invalid MSF blocks")

    def block(number):
        if number >= block_count:
            raise ValueError("MSF block outside file")
        return raw[number * block_size:(number + 1) * block_size]

    count = (directory_size + block_size - 1) // block_size
    if count * 4 > block_size or directory_size > len(raw):
        raise ValueError("MSF directory budget")
    directory = b"".join(block(u32(block(block_map), n * 4)) for n in range(count))[:directory_size]
    streams = u32(directory, 0)
    if streams > 4096 or 4 + streams * 4 > len(directory):
        raise ValueError("MSF stream count")
    cursor = 4 + streams * 4
    total = 0
    result = []
    for n in range(streams):
        size = u32(directory, 4 + n * 4)
        if size == 0xffffffff:
            result.append(b"")
            continue
        if size > len(raw):
            raise ValueError("MSF stream size")
        total += size
        if total > 32 * 1024**2:
            raise ValueError("MSF aggregate stream budget")
        pages = (size + block_size - 1) // block_size
        data = b"".join(block(u32(directory, cursor + p * 4)) for p in range(pages))[:size]
        cursor += pages * 4
        result.append(data)
    return result


def type_records(stream):
    if not stream:
        return {}
    header, first, end, size = (u32(stream, n) for n in (4, 8, 12, 16))
    if header < 20 or header + size > len(stream) or end < first or end - first > 100000:
        raise ValueError("CodeView type stream budget")
    records, offset = {}, header
    for index in range(first, end):
        length = u16(stream, offset)
        if length < 2 or offset + 2 + length > header + size:
            raise ValueError("CodeView record length")
        records[index] = (u16(stream, offset + 2), stream[offset + 4:offset + 2 + length])
        offset += length + 2
    if offset != header + size:
        raise ValueError("CodeView type byte count")
    return records


def inspect_pdb(path: Path):
    with path.open("rb") as stream:
        raw = stream.read(16 * 1024**2 + 1)
    streams = msf_streams(raw)
    if len(streams) < 5:
        raise ValueError("PDB lacks required streams")
    types = type_records(streams[2])
    ids = type_records(streams[4]) if len(streams) > 4 else {}
    primitive = {0x03: "void", 0x10: "char", 0x20: "uint8", 0x70: "char",
                 0x74: "int32", 0x75: "uint32", 0x76: "int64", 0x77: "uint64",
                 0x40: "float32", 0x41: "float64", 0x12: "int32", 0x22: "uint32"}

    def spelling(index, visited=()):
        if index in visited or len(visited) >= 16:
            return None
        if index < 0x1000:
            return primitive.get(index)
        leaf, data = types.get(index, (None, b""))
        chain = (*visited, index)
        if leaf == 0x1001:  # LF_MODIFIER
            base = spelling(u32(data, 0), chain)
            return ("const " if u16(data, 4) & 1 else "") + base if base else None
        if leaf == 0x1002:  # LF_POINTER
            base = spelling(u32(data, 0), chain)
            return base + "*" if base else None
        if leaf in (0x1504, 0x1505):  # LF_CLASS/LF_STRUCTURE (small numeric size supported)
            size = u16(data, 16)
            return "struct " + cstring(data, 18) if size < 0x8000 else None
        return None

    functions, unsupported = {}, {}
    for index, (leaf, data) in ids.items():
        if leaf != 0x1601:  # LF_FUNC_ID
            continue
        name = cstring(data, 8)
        procedure = types.get(u32(data, 4))
        if not procedure or procedure[0] != 0x1008:
            unsupported[name] = "non-LF_PROCEDURE"
            continue
        record = procedure[1]
        count, arguments = u16(record, 6), types.get(u32(record, 8))
        args = []
        if arguments and arguments[0] == 0x1201:
            data_args = arguments[1]
            arg_count = u32(data_args, 0)
            if arg_count > 256 or 4 + arg_count * 4 > len(data_args):
                raise ValueError("CodeView argument list budget")
            args = [spelling(u32(data_args, 4 + n * 4)) for n in range(arg_count)]
        functions[name] = {"return_type": spelling(u32(record, 0)), "argument_count": count,
                           "arguments": args, "calling_convention_code": record[4],
                           "func_id": index}
    procedures = {}
    dbi = streams[3]
    module_end = 64 + u32(dbi, 24)
    if module_end > len(dbi):
        raise ValueError("DBI module size")
    cursor = 64
    while cursor < module_end:
        symbol_stream, symbol_size = u16(dbi, cursor + 34), u32(dbi, cursor + 36)
        name_end = dbi.find(b"\0", cursor + 64)
        object_end = dbi.find(b"\0", name_end + 1) if name_end >= 0 else -1
        if object_end < 0:
            raise ValueError("DBI module names")
        cursor = (object_end + 4) & ~3
        if symbol_stream == 0xffff:
            continue
        if symbol_stream >= len(streams) or symbol_size > len(streams[symbol_stream]):
            raise ValueError("DBI symbol stream")
        symbols = streams[symbol_stream]
        offset, current = 4, None
        while offset < symbol_size:
            length, kind = u16(symbols, offset), u16(symbols, offset + 2)
            if length < 2 or offset + length + 2 > symbol_size:
                raise ValueError("DBI symbol record")
            data = symbols[offset + 4:offset + 2 + length]
            if kind in (0x110f, 0x1110, 0x1146, 0x1147):
                current = cstring(data, 35)
                procedures[current] = {"code_size": u32(data, 12), "section_offset": u32(data, 28),
                                       "section": u16(data, 32), "locals": [], "parameter_symbols": 0}
            elif kind == 0x113e and current:  # S_LOCAL
                entry = {"name": cstring(data, 6), "type": spelling(u32(data, 0)),
                         "parameter": bool(u16(data, 4) & 1)}
                procedures[current]["locals"].append(entry)
                procedures[current]["parameter_symbols"] += entry["parameter"]
            elif kind == 0x0006:
                current = None
            offset += length + 2
    info = streams[1]
    return {"schema": "pdb-coverage-v1", "sha256": hashlib.sha256(raw).hexdigest(),
            "guid_hex": info[12:28].hex(), "age": u32(info, 8),
            "streams": len(streams), "tpi_records": len(types), "ipi_records": len(ids),
            "functions": functions, "procedures": procedures, "unsupported": unsupported,
            "scope": "MSF7 TPI/IPI and DBI procedures/locals; no DIA or optimized location ranges",
            "complete_pdb_reader": False}
