"""Audit-only wire ABI minifilter v1. Не открывает пути и не подключает драйвер.

Для будущего SYSTEM-consumer через FilterSendMessage. Записи — подсказки о событиях,
НЕ удостоверенные вердикты и НЕ разрешения на изоляцию/удаление.
"""
import struct
from dataclasses import dataclass
from enum import IntEnum

VERSION = 1
NAME_CHARS = 1024
BATCH_EVENTS = 16
HEADER = struct.Struct("<IIII")
EVENT = struct.Struct(f"<QQII{NAME_CHARS * 2}s")
PACKET_SIZE = HEADER.size + BATCH_EVENTS * EVENT.size
PORT_NAME = r"\StretchBITAuditPort"


class Operation(IntEnum):
    OPEN = 1
    WRITABLE_CLEANUP = 2  # writable handle closing, не доказательство законченной записи


@dataclass(frozen=True)
class Event:
    sequence: int
    pid: int
    operation: Operation
    nt_path: str


@dataclass(frozen=True)
class Batch:
    events: tuple[Event, ...]
    dropped: int


def drain_request() -> bytes:
    return struct.pack("<II", VERSION, 1)


def decode(data: bytes) -> Batch:
    if len(data) != PACKET_SIZE:
        raise ValueError("Неверный размер audit-пакета")
    size, version, count, dropped = HEADER.unpack_from(data)
    if size != PACKET_SIZE or version != VERSION or count > BATCH_EVENTS:
        raise ValueError("Неверный заголовок audit-пакета")
    events = []
    previous = 0
    for index in range(count):
        seq, pid, operation, name_bytes, raw = EVENT.unpack_from(
            data, HEADER.size + index * EVENT.size)
        if seq <= previous or pid == 0 or pid > 0xFFFFFFFF:
            raise ValueError("Неверная идентичность audit-события")
        if not 0 < name_bytes <= NAME_CHARS * 2 or name_bytes % 2:
            raise ValueError("Неверная длина пути audit-события")
        try:
            kind = Operation(operation)
            path = raw[:name_bytes].decode("utf-16-le", errors="strict")
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Неверное audit-событие") from exc
        if not path.startswith("\\Device\\") or "\0" in path:
            raise ValueError("Ожидался нормализованный NT-путь")
        events.append(Event(seq, pid, kind, path))
        previous = seq
    return Batch(tuple(events), dropped)
