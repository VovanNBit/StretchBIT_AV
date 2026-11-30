"""Только сериализация в памяти, никаких подключений/загрузки драйверов."""
import struct

import pytest

from service import filterprotocol as protocol


def packet(*, operation=1, name=r"\Device\HarddiskVolume3\test.bin", seq=1, pid=123,
           name_bytes=None):
    raw = name.encode("utf-16-le")
    event = protocol.EVENT.pack(seq, pid, operation,
                                len(raw) if name_bytes is None else name_bytes, raw)
    return (protocol.HEADER.pack(protocol.PACKET_SIZE, 1, 1, 7) + event +
            bytes((protocol.BATCH_EVENTS - 1) * protocol.EVENT.size))


def test_abi_layout_and_request():
    assert protocol.EVENT.size == 2072
    assert protocol.PACKET_SIZE == 33168
    assert protocol.drain_request() == struct.pack("<II", 1, 1)
    result = protocol.decode(packet())
    assert result.dropped == 7 and len(result.events) == 1
    assert result.events[0].operation == protocol.Operation.OPEN
    assert result.events[0].pid == 123


@pytest.mark.parametrize("kwargs", [
    {"operation": 3}, {"name": r"C:\test.bin"}, {"name": "\\Device\\bad\0name"},
    {"seq": 0}, {"pid": 0}, {"pid": 0x100000000},
    {"name_bytes": 0}, {"name_bytes": 3}, {"name_bytes": 2050},
])
def test_invalid_events_rejected(kwargs):
    with pytest.raises(ValueError):
        protocol.decode(packet(**kwargs))


@pytest.mark.parametrize("offset,value", [(0, 10), (4, 2), (8, 17)])
def test_invalid_header_rejected(offset, value):
    data = bytearray(packet())
    struct.pack_into("<I", data, offset, value)
    with pytest.raises(ValueError):
        protocol.decode(data)


@pytest.mark.parametrize("data", [b"", b"x", bytes(protocol.PACKET_SIZE - 1),
                                 bytes(protocol.PACKET_SIZE + 1)])
def test_packet_length_must_be_exact(data):
    with pytest.raises(ValueError):
        protocol.decode(data)


def test_invalid_unicode_rejected():
    data = bytearray(packet(name_bytes=2))
    data[protocol.HEADER.size + 24:protocol.HEADER.size + 26] = b"\x00\xd8"
    with pytest.raises(ValueError):
        protocol.decode(data)


def test_duplicate_sequences_rejected():
    data = bytearray(packet())
    struct.pack_into("<I", data, 8, 2)
    start = protocol.HEADER.size
    data[start + protocol.EVENT.size:start + 2 * protocol.EVENT.size] = data[
        start:start + protocol.EVENT.size]
    with pytest.raises(ValueError):
        protocol.decode(data)
