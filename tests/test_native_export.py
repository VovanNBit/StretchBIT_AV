"""Листинг нативного модуля, отказоустойчивость сохранения и управление во вкладке."""
from dataclasses import replace
from pathlib import Path
import re
import threading
from types import SimpleNamespace

import pytest

from analyzer import native_export, rizin
from analyzer.native_controller import IMPROVED, STANDARD
from analyzer.native_profile import sha256_file
from analyzer.native_tasks import AnalysisCancelled, Cancellation
from analyzer.unpack import Node


def functions(path):
    digest = sha256_file(path)
    return tuple(Node(f"{name}  {address}", "function", owner=str(path), ref=address, lang="c",
                      native_sha256=digest)
                 for name, address in (("старт", "0x4010"), ("foo", "0x4000"), ("bar", "0x4020")))


@pytest.fixture
def nodes(tmp_path):
    p = tmp_path / "с пробелами.dll"
    p.write_bytes(b"sample")
    return functions(p)


def write(nodes, dest, render, *, token=None, mode=STANDARD, progress=lambda *_: None, original=None):
    return native_export.export_listing(SimpleNamespace(render=render), nodes, mode, dest,
                                        token or Cancellation(), progress, original=original)


def test_listing_addresses_lines_comments_and_unopened_functions(nodes, tmp_path):
    dest = tmp_path / "вывод.c"
    nodes[1].name = "a */\nint injected;\\"
    first = "// WARNING: important\nint start(void)\n{\n    return 17;\n}"
    calls = []
    events = []
    def render(n, mode, token):
        calls.append((n.ref, mode))
        if n is nodes[0]:
            return first, "c", "без изменений"
        if n is nodes[1]:
            return "; Flow exceeded\r\nmov eax, ebx */\nend\\", "asm", "Показан ассемблер."
        return "ошибка\nвторая строка", "", "Нет кода."

    result = write(nodes, dest, render, mode=IMPROVED, progress=lambda *args: events.append(args))
    assert calls == [(n.ref, IMPROVED) for n in nodes]
    assert events == [(i, len(nodes), n.ref) for i, n in enumerate(nodes, 1)]
    assert (result.c, result.asm, result.errors, result.warnings) == (1, 1, 1, 1)
    text = dest.read_bytes().decode("utf-8")
    assert first in text and "\r" not in text and text.count("WARNING:") == 1
    assert "с пробелами.dll" in text and str(tmp_path) not in text and nodes[0].native_sha256 in text
    assert "улучшенный" in text and "старт" in text
    rows = re.findall(r"^// +(\d+) +(C|ASM|ERR) +(0x[0-9a-f]+) ", text, re.M)
    assert len(rows) == 3
    lines = text.splitlines()
    for (line, kind, ref), node in zip(rows, nodes):
        assert ref == node.ref and f"{kind} · {ref} " in lines[int(line) - 1]
    assert "// mov eax, ebx */" in text and "// вторая строка" in text
    assert all(not line.endswith("\\") and (not line or line.startswith("// "))
               for line in lines[int(rows[1][0]) - 1:])
    assert not list(tmp_path.glob("*.tmp"))


def test_isolated_function_read_error_then_success(nodes, tmp_path):
    def render(n, *_):
        if n is nodes[0]:
            raise rizin.RizinError("таймаут", command="pdgj @ 0x4010")
        return "void f() {}\n", "c", ""
    result = write(nodes, tmp_path / "file.c", render)
    assert (result.c, result.errors) == (2, 1)
    assert "// таймаут\n" in result.path.read_text("utf-8")


@pytest.mark.parametrize("reason", ["cancel", "input", "destination", "io", "fatal", "no-output"])
def test_abort_preserves_destination_and_removes_temporary_file(nodes, tmp_path, monkeypatch, reason):
    dest = tmp_path / "output.c"
    dest.write_bytes(b"existing")
    def render(n, mode, token):
        if reason == "no-output":
            return "", "", "Ошибка"
        if n is nodes[-1]:
            if reason == "cancel":
                token.cancel()
            elif reason == "input":
                Path(n.owner).write_bytes(b"second")
            elif reason == "destination":
                dest.write_bytes(b"user changed it")
            elif reason == "fatal":
                raise rizin.RizinError("broken session", command="aflj")
        return "void a() {}", "c", ""
    if reason == "io":
        def fail(*args):
            raise PermissionError("locked")
        monkeypatch.setattr(native_export.os, "replace", fail)
    with pytest.raises((rizin.RizinError, OSError, AnalysisCancelled)):
        write(nodes, dest, render)
    assert dest.read_bytes() == (b"user changed it" if reason == "destination" else b"existing")
    assert not list(tmp_path.glob("*.tmp"))


def test_source_and_nested_container_are_protected(tmp_path):
    container, image = tmp_path / "root.c", tmp_path / "child.c"
    container.write_bytes(b"root")
    image.write_bytes(b"child")
    for dest in (container, image):
        with pytest.raises(ValueError, match="исходный файл"):
            write(functions(image), dest, lambda *_: pytest.fail("render"), original=container)
    assert container.read_bytes() == b"root" and image.read_bytes() == b"child"


@pytest.mark.parametrize("invalid", ["owner", "digest", "empty", "wrong-type", "extension"])
def test_different_images_and_invalid_requests_refused(nodes, tmp_path, invalid):
    bad = {"owner": dict(owner=str(tmp_path / "other.dll")), "digest": dict(native_sha256="b" * 64),
           "wrong-type": dict(kind="file")}
    if invalid == "empty":
        nodes = ()
    elif invalid in bad:
        nodes = (nodes[0], replace(nodes[1], **bad[invalid]))
    dest = tmp_path / ("image.exe" if invalid == "extension" else "image.c")
    with pytest.raises(ValueError):
        write(nodes, dest, lambda *_: pytest.fail("render"))
    assert not dest.exists()


@pytest.fixture
def tab(nodes, monkeypatch):
    from analyzer.decompview import QApplication, DecompileTab
    app = QApplication.instance() or QApplication([])
    t = DecompileTab()
    monkeypatch.setattr(t._native, "functions", lambda n, token: (list(functions(Path(n.path))), "три"))
    yield t
    t.dispose()
    t.deleteLater()
    app.processEvents()


def wait(tab):
    from analyzer.decompview import QApplication
    tab._pending.result(timeout=5)
    QApplication.processEvents()


def select(tab, nodes):
    n = Node("child", "pe", path=nodes[0].owner, lang="native")
    item = tab._add(None, n)
    tab.tree.setCurrentItem(item)
    wait(tab)
    assert not tab.btn_export_all.isHidden()
    return item.child(0)


def test_gui_export_group_selected_function_and_different_module(tab, nodes, tmp_path, monkeypatch):
    from analyzer.decompview import QFileDialog
    calls = []
    def render(n, mode, token, preview=None):
        calls.append((n.owner, mode, n.ref))
        return f"void f_{n.ref}() {{}}", "c", "note"
    monkeypatch.setattr(tab._native, "render", render)
    assert tab.btn_export_all.isHidden()
    group = select(tab, nodes)
    tab.tree.setCurrentItem(group)
    assert not tab.btn_export_all.isHidden()
    other = tmp_path / "other.dll"
    other.write_bytes(b"other")
    select(tab, functions(other))
    assert not hasattr(tab, "mode")
    tab.tree.setCurrentItem(group.child(1))
    wait(tab)
    visible = tab.code.toPlainText()
    calls.clear()
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(tmp_path / "out"), ""))
    tab.btn_export_all.click()
    assert tab._exporting and not tab.tree.isEnabled() and not tab.btn_export_all.isEnabled()
    assert not tab.listing_progress.isHidden()
    wait(tab)
    assert not tab._exporting and tab.tree.isEnabled() and tab.btn_export_all.isEnabled()
    assert tab._export_text == visible == tab.code.toPlainText() and tab.btn_export.isEnabled()
    assert calls == [(n.owner, IMPROVED, n.ref) for n in nodes]
    assert (tmp_path / "out.c").read_text("utf-8").count("void f_") == 3
    assert "Сохранено" in tab.status.text() and tab.listing_progress.isHidden()
    tab.tree.setCurrentItem(tab._add(None, Node("text", "folder")))
    assert tab.btn_export_all.isHidden()


@pytest.mark.parametrize("action", ["stop", "replace", "dispose"])
def test_gui_cancel_during_render_and_ignore_stale_completion(tab, nodes, tmp_path, monkeypatch, action):
    from analyzer.decompview import QFileDialog
    started = threading.Event()
    dest = tmp_path / "out.c"
    dest.write_bytes(b"keep")
    def render(n, mode, token, preview=None):
        started.set()
        assert token.event.wait(4)
        token.check()
    monkeypatch.setattr(tab._native, "render", render)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(dest), ""))
    select(tab, nodes)
    tab.btn_export_all.click()
    old = tab._request
    assert started.wait(3)
    if action == "stop":
        tab.btn_stop.click()
    elif action == "replace":
        tab.set_file(None)
    else:
        tab.dispose()
    wait(tab)
    assert not tab._exporting and tab.listing_progress.isHidden()
    if action == "stop":
        assert "остановлен" in tab.status.text() and tab.btn_export_all.isEnabled()
    tab._on_listing_finished(old, "STALE")
    assert tab.status.text() != "STALE"
    assert dest.read_bytes() == b"keep" and not list(tmp_path.glob("*.tmp"))


def test_new_image_during_dialog_does_not_start_export(tab, nodes, tmp_path, monkeypatch):
    from analyzer.decompview import QFileDialog
    dest = tmp_path / "out.c"
    def dialog(*args):
        tab.set_file(None)
        return str(dest), ""
    monkeypatch.setattr(QFileDialog, "getSaveFileName", dialog)
    select(tab, nodes)
    tab.btn_export_all.click()
    assert not tab._exporting and tab.btn_export_all.isHidden() and not dest.exists()


@pytest.mark.skipif(native_export.os.name != "nt", reason="Windows FILE_SHARE_READ")
def test_export_pins_file_and_hashes_once_per_boundary(nodes, tmp_path, monkeypatch):
    from unittest.mock import Mock
    from analyzer import native_controller as nc

    source = Path(nodes[0].owner)
    controller = nc.NativeController()
    engine = SimpleNamespace(abort=lambda: None, analyzed=True, gui_code=lambda addr: ("void f() {}", ()))
    monkeypatch.setattr(controller, "_standard_session", lambda *args: engine)
    monkeypatch.setattr(nc.native_integration, "gui_preflight", lambda *args: "no-input")
    hashes = Mock(wraps=sha256_file)
    monkeypatch.setattr(native_export, "sha256_file", hashes)
    monkeypatch.setattr(nc, "sha256_file", hashes)

    def progress(*args):
        with pytest.raises(PermissionError):
            source.write_bytes(b"changed")

    result = native_export.export_listing(controller, nodes, IMPROVED, tmp_path / "out.c",
                                          Cancellation(), progress)
    assert result.c == len(nodes) and hashes.call_count == 2
    source.write_bytes(b"changed")
    with pytest.raises(rizin.RizinError):
        controller.render(nodes[0], IMPROVED, Cancellation())


@pytest.mark.skipif(native_export.os.name != "nt", reason="Windows FILE_SHARE_READ")
def test_export_cancel_releases_lock_and_busy_file_uses_full_checks(nodes, tmp_path, monkeypatch):
    from analyzer import native_controller as nc

    source = Path(nodes[0].owner)
    controller = nc.NativeController()
    token = Cancellation()
    with pytest.raises(AnalysisCancelled):
        native_export.export_listing(controller, nodes, IMPROVED, tmp_path / "out.c",
                                     token, lambda *_: token.cancel())
    with source.open("r+b") as writer, controller.export_image(source, nodes[0].native_sha256):
        writer.write(b"change")
        writer.flush()
        assert controller._digest(source) != nodes[0].native_sha256
