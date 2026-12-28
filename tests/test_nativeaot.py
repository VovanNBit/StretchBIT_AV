"""Миниатюрный PE без исполняемого кода. Никаких внешних игр, PDB или SDK."""
import struct
from types import SimpleNamespace

import pefile
import pytest

from analyzer import decompile, nativeaot as aot, unpack
from analyzer.native_controller import NativeController
from analyzer.native_tasks import AnalysisCancelled, Cancellation

BASE = 0x140000000
VA = BASE + 0x1010


def uint(value):
    for width in range(1, 5):
        if value < 1 << (7 * width):
            return ((value << width) | ((1 << (width - 1)) - 1)).to_bytes(width, "little")
    return b"\x0f" + struct.pack("<I", value)


def row(*values):
    return b"".join(map(uint, values))


def sample(tmp_path, *, stack=True, invoke=True, tfm=True, conflict=False):
    data = bytearray(0x1800)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    struct.pack_into("<4sHHIIIHH", data, 128, b"PE\0\0", 0x8664, 2, 0, 0, 0, 240, 0x22)
    opt = 152
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<QII", data, opt + 24, BASE, 4096, 512)
    struct.pack_into("<II", data, opt + 56, 0x4000, 512)
    struct.pack_into("<I", data, opt + 108, 16)
    for i, (name, size, offset, flags) in enumerate(((b".text", 512, 512, 0x60000020),
                                                      (b".rdata", 0x1400, 1024, 0x40000040))):
        struct.pack_into("<8sIIII12xI", data, opt + 240 + 40 * i, name, size, (i + 1) * 4096, size, offset, flags)

    def put(offset, value):
        data[offset:offset + len(value)] = value

    def meta(offset, *values):
        put(0x600 + offset, row(*values))

    def string(offset, value):
        put(0x600 + offset, uint(len(value)) + value.encode())

    put(0x600, b"\xfd\xdf\xad\xde" + row(1, 32))
    meta(32, 1, 512, 0, 11, 0, 0, 0, 0, 0, 80, 0, 0, 1, 220)
    meta(80, 32 << 7 | 0x38, 0, 0, 0, 1, 100)
    meta(100, 80 << 7 | 0x2F, 528, 1, 128, 0, 0)
    meta(128, 0, 0, 100, 544, 0, 0, 0, 0, 1, 160)
    meta(160, 0, 0, 560, 0)
    meta(180, 0, 0, 580, 0)
    meta(220, 240 << 7 | 0x36, 1, 600 << 7 | 0x1A)
    meta(240, 260, 280)
    meta(260, 0, 0, 640)
    meta(280, 0, 0, 300, 660, 0, 0, 0)
    meta(300, 320 << 7 | 0x2F, 700)
    meta(320, 340 << 7 | 0x2F, 720)
    meta(340, 80 << 7 | 0x2F, 740)
    for offset, text in [(512, "Example"), (528, "Demo"), (544, "Settings"), (560, "Save"), (580, "Other"),
                         (600, ".NETCoreApp,Version=v11.0"), (640, ".ctor"),
                         (660, "TargetFrameworkAttribute" if tfm else "OtherAttribute"),
                         (700, "Versioning"), (720, "Runtime"), (740, "System")]:
        string(offset, text)
    sections = [(201, 8, 0x500), (202, 8, 0x508), (204, 8, 0x510), (313, 1024, 0x600)]
    token = 0x3A << 25 | 128
    if stack:
        record = struct.pack("<IBI", 1, 7, token) + row(580 if conflict else 560, 0)
        put(0xA00, record + struct.pack("<i", VA - BASE - 0x2600 - len(record)))
        sections.append((327, len(record) + 4, 0xA00))
    if invoke:
        for kind, at, contents in ((301, 0xB00, row(0, token)), (306, 0xC00, row(32, 160, 0, 1))):
            table = b"\x00\x02\x04\x00\x02" + contents
            put(at, table)
            sections.append((kind, len(table), at))
        put(0xD00, struct.pack("<ii", 0, VA - BASE - 0x2904))
        sections.append((308, 8, 0xD00))
    struct.pack_into("<4sHHIHBB", data, 0x400, b"RTR\0", 26, 1, 0, len(sections), 16, 1)
    for i, (kind, size, at) in enumerate(sections):
        struct.pack_into("<IIQ", data, 0x410 + 16 * i, kind, size, BASE + 0x1C00 + at)
    path = tmp_path / "Пример.exe"
    path.write_bytes(data)
    return path


def explore(path):
    node = unpack.Node(path.name, path=str(path))
    unpack._explore_pe(node, path, path.parent, unpack.Budget(), 0)
    return node


def test_catalog_is_lazy_and_not_a_scanned_file(tmp_path):
    root = explore(sample(tmp_path))
    assert root.lang == "native" and root.files() == []
    group, = root.children
    scope, = group.children
    assert group.kind == "nativeaot" and scope.name == "Example  ·  .NET 11.0"
    assert "Demo.Settings\n    Save" in decompile.decompile(scope)[0]
    scope.name = "Changed"
    with pytest.raises(ValueError):
        decompile.decompile(scope)


def test_no_version_guessed_from_random_strings(tmp_path):
    root = explore(sample(tmp_path, tfm=False))
    assert "11.0" not in root.note and root.children[0].children[0].name == "Example"


def test_report_and_code_distinguish_nativeaot(tmp_path):
    from analyzer import code, report
    path = sample(tmp_path)
    pe = report.read_pe(path, path.stat().st_size)
    assert pe.nativeaot and dict(pe.header)["Целевые версии сборок .NET"] == "11.0"
    assert "NativeAOT" in code._pe_view(path, pe).note
    assert aot.frameworks({i: aot.Scope("A", 0, ver) for i, ver in
                           enumerate(["8.0", "11.0", "8.0", "", "6.0"])}) == "11.0, 8.0, 6.0"


def test_stack_reference_and_untrusted_hidden_entry(tmp_path):
    path = sample(tmp_path, invoke=False)
    with path.open("r+b") as f:
        f.seek(0xA05)
        f.write(struct.pack("<I", 0x3D << 25 | 360))
        f.seek(0x600 + 360)
        f.write(row(380 << 7 | 0x30, 544))
        f.seek(0x600 + 380)
        f.write(row(400 << 7 | 0x39, 528))
    root = explore(path)
    assert aot.function_names(root, [{"addr": VA}]) == {VA: "Demo.Settings.Save"}
    with path.open("r+b") as f:
        f.seek(0xA04)
        f.write(b"\x17")
    assert not aot.function_names(root, [{"addr": VA}])


def test_bad_invocation_table_does_not_break_stack_names(tmp_path):
    path = sample(tmp_path)
    with path.open("r+b") as f:
        f.seek(0xC00)
        f.write(b"\xff")
    root = explore(path)
    assert aot.function_names(root, [{"addr": VA}]) == {VA: "Demo.Settings.Save"}


def test_metadata_preview_is_bounded_and_cycles_stop(tmp_path, monkeypatch):
    path = sample(tmp_path)
    root = explore(path)
    scope = root.children[0].children[0]
    monkeypatch.setattr(aot, "MAX_TEXT", 4)
    assert "предел" in decompile.decompile(scope)[0]
    with path.open("r+b") as f:
        f.seek(0x600 + 100)
        f.write(row(100 << 7 | 0x2F, 528, 1, 128, 0, 0))
    assert "недоступна" in decompile.decompile(scope)[0]


@pytest.mark.parametrize("stack,invoke,conflict,expected", [
    (True, False, False, True), (False, True, False, True), (True, True, False, True),
    (True, True, True, False), (False, False, False, False),
])
def test_exact_address_only_and_preserved_rizin_name(tmp_path, monkeypatch, stack, invoke, conflict, expected):
    root = explore(sample(tmp_path, stack=stack, invoke=invoke, conflict=conflict))
    funcs = [{"name": "fcn.1", "addr": VA, "size": 20}, {"name": "fcn.2", "addr": VA + 1, "size": 19}]
    controller = NativeController()
    engine = SimpleNamespace(functions=lambda: funcs, abort=lambda: None)
    monkeypatch.setattr(controller, "_standard_session", lambda *_: engine)
    (first, second), _ = controller.functions(root, Cancellation())
    assert first.name.startswith("Demo.Settings.Save" if expected else "fcn.1")
    assert ("fcn.1" in first.note) == expected
    assert first.ref == hex(VA) and first.native_sha256 == root.native_sha256
    assert second.name.startswith("fcn.2") and funcs[0]["name"] == "fcn.1"


@pytest.mark.parametrize("pos,value", [(0x400, b"fake"), (0x40E, b"\x04"), (0x410, b"\x99"), (0x438, b"\xff"*8)])
def test_bad_header_or_unmapped_pointer_is_not_aot(tmp_path, pos, value):
    path = sample(tmp_path)
    with path.open("r+b") as f:
        f.seek(pos)
        f.write(value)
        f.seek(0, 2)
        f.write(b"NativeAOT .NETCoreApp,Version=v11.0 Ferrite.Compiler RTR\0")
    with pefile.PE(str(path), fast_load=True) as pe:
        assert aot.identify(pe) is None


def test_clr_still_uses_ilspy(tmp_path, monkeypatch):
    path = sample(tmp_path)
    with path.open("r+b") as f:
        f.seek(152 + 112 + 14 * 8)
        f.write(struct.pack("<II", 0x2080, 72))
    monkeypatch.setattr(unpack, "_explore_dotnet", lambda *args: None)
    root = explore(path)
    assert root.lang == "csharp" and not root.children


def test_damaged_metadata_does_not_break_native_analysis(tmp_path):
    path = sample(tmp_path)
    with path.open("r+b") as f:
        f.seek(0x604)
        f.write(b"\xff")
    root = explore(path)
    assert root.lang == "native" and not root.children[0].children
    assert not aot.function_names(root, [{"addr": VA}])


def test_cancel_is_not_treated_as_missing_metadata(tmp_path):
    root = explore(sample(tmp_path))
    token = Cancellation()
    token.cancel()
    with pytest.raises(AnalysisCancelled):
        aot.function_names(root, [{"addr": VA}], token.check)


@pytest.mark.parametrize("value", [0, 127, 128, 2**14, 2**21, 2**28, 2**32-1])
def test_compressed_integer_bounds(value):
    encoded = uint(value)
    reader = aot.Reader(encoded, (0, len(encoded), 0))
    assert reader.uint(0) == (value, len(encoded))
    with pytest.raises(ValueError):
        aot.Reader(encoded, (0, len(encoded) - 1, 0)).uint(0)


def test_offscreen_catalog_stays_above_functions(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from analyzer.decompview import DecompileTab

    app = QApplication.instance() or QApplication([])
    root = explore(sample(tmp_path))
    widget = DecompileTab()
    fake = SimpleNamespace(functions=lambda: [{"addr": VA, "name": "fcn.example", "size": 8}], abort=lambda: None)
    monkeypatch.setattr(widget._native, "_standard_session", lambda *_: fake)
    try:
        widget._on_unpacked(widget._run, root, {})
        widget._pending.result(timeout=5)
        app.processEvents()
        top = widget.tree.topLevelItem(0)
        group = top.child(0)
        assert not group.isExpanded() and group.child(0).text(0).startswith("Example")
        assert "Demo.Settings.Save" in top.child(1).child(0).text(0)
        group.setExpanded(True)
        widget.tree.setCurrentItem(group.child(0))
        widget._pending.result(timeout=5)
        app.processEvents()
        assert "Demo.Settings\n    Save" in widget.code.toPlainText()
        assert not widget.btn_export.isEnabled()
    finally:
        widget.dispose()
        widget.deleteLater()
        app.processEvents()
