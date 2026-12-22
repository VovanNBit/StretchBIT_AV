import os
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from analyzer import native_controller as controller
from analyzer.native_tasks import AnalysisCancelled, Cancellation
from analyzer.unpack import Node


@pytest.fixture
def node(tmp_path):
    p = tmp_path / "image.dll"
    p.write_bytes(b"image")
    return Node("f", "function", owner=str(p), ref="0x1000", lang="c")


def test_cancel_before_bind_and_after_unbind():
    token = Cancellation()
    calls = []
    with token.bind(lambda: calls.append(True)):
        pass
    token.cancel()
    assert calls == []
    with pytest.raises(AnalysisCancelled), token.bind(lambda: None):
        pass


def test_cancel_does_not_wait_for_engine_lock():
    from analyzer.rizin import RizinSession
    session = RizinSession.__new__(RizinSession)
    session.lock = threading.RLock()
    session.proc = SimpleNamespace(poll=lambda: None, kill=lambda: called.set())
    called = threading.Event()
    with session.lock:
        thread = threading.Thread(target=session.abort)
        thread.start()
        assert called.wait(1)
    thread.join()


def test_modes_cache_hash_invalidation_and_lru(node, monkeypatch):
    c = controller.NativeController(max_entries=2)
    calls = []
    monkeypatch.setattr(c, "_baseline", lambda *a: (calls.append(True) or "base", "c", "standard"))
    monkeypatch.setattr(c, "_try_improve", lambda *a: ("better", "accepted"))
    token = Cancellation()
    assert c.render(node, controller.STANDARD, token)[0] == "base"
    assert c.render(node, controller.IMPROVED, token)[0] == "better"
    c.render(node, controller.STANDARD, token)
    assert len(calls) == 1
    Path(node.owner).write_bytes(b"changed")
    c.render(node, controller.STANDARD, token)
    assert len(calls) == 2 and len(c._cache) == 2
    c.clear()
    assert not c._cache and c._bytes == 0


@pytest.mark.parametrize("reason", ["unsupported-context", "verifier-rejected", "crash"])
def test_fallback(node, monkeypatch, reason):
    c = controller.NativeController()
    monkeypatch.setattr(c, "_baseline", lambda *a: ("base", "c", "standard"))

    def run(*a, **k):
        if reason == "crash":
            raise OSError("worker missing")
        return "base", reason
    monkeypatch.setattr(c, "_try_improve", run)
    text, lang, note = c.render(node, controller.IMPROVED, Cancellation())
    assert text == "base" and lang == "c"
    assert reason in note or "OSError" in note
    assert bool([k for k in c._cache if k[2] == controller.IMPROVED]) == (reason != "crash")


def test_cancel_after_preview_preserves_only_standard_cache(node, monkeypatch):
    token = Cancellation()
    c = controller.NativeController()
    shown = []

    def run(*a):
        assert shown == ["base"]
        token.cancel()
        raise OSError("cancelled IPC")
    monkeypatch.setattr(c, "_try_improve", run)
    monkeypatch.setattr(c, "_baseline", lambda *a: ("base", "c", "standard"))
    with pytest.raises(AnalysisCancelled):
        c.render(node, controller.IMPROVED, token, lambda t, *a: shown.append(t))
    assert [k[2] for k in c._cache] == [controller.STANDARD]


def test_byte_budget_and_clear_during_inflight(node, monkeypatch):
    c = controller.NativeController(max_bytes=16)
    monkeypatch.setattr(c, "_baseline", lambda *a: ("x" * 100, "c", "large"))
    c.render(node, controller.STANDARD, Cancellation())
    assert not c._cache
    c = controller.NativeController()

    def cleared(*a):
        c.clear()
        return "base", "c", "note"
    monkeypatch.setattr(c, "_baseline", cleared)
    c.render(node, controller.STANDARD, Cancellation())
    assert not c._cache


def test_baseline_owned_session_reused_not_cancelled_when_idle(node, monkeypatch):
    instances = []
    closed = threading.Event()

    class Engine:
        def __init__(self, *a, **k):
            instances.append(self)
            self.proc = SimpleNamespace(poll=lambda: None)
            self.analyzed = False
            self.aborted = False

        def detach_cancellation(self):
            pass

        def abort(self):
            self.aborted = True

        def close(self):
            closed.set()

        def functions(self):
            return [{"name": "f", "addr": 4096, "size": 1}]

        def gui_code(self, address):
            return "C", ()
    monkeypatch.setattr(controller.rizin, "RizinSession", Engine)
    c = controller.NativeController()
    token = Cancellation()
    binary = Node("image", "pe", path=node.owner, lang="native")
    c.functions(binary, token)
    token.cancel()
    assert not instances[0].aborted
    c.render(node, controller.STANDARD, Cancellation())
    assert len(instances) == 1
    c.clear()
    assert instances[0].aborted and closed.wait(1)


def test_real_rizin_startup_cancellation_reaps_process():
    from contextlib import contextmanager
    import sys
    import psutil
    from analyzer import rizin
    if not rizin.available():
        pytest.skip("Rizin input unavailable")
    bound = threading.Event()

    class Token(Cancellation):
        @contextmanager
        def bind(self, callback):
            with super().bind(callback):
                bound.set()
                yield
    token = Token()
    previous = {p.pid for p in psutil.Process().children(recursive=True)}
    outcome = []

    def run():
        try:
            with rizin.RizinSession(Path(sys.executable), cancel=token) as engine:
                token.check()
                engine.functions()
        except Exception as exc:
            outcome.append(type(exc).__name__)
    thread = threading.Thread(target=run)
    thread.start()
    assert bound.wait(5)
    token.cancel()
    thread.join(6)
    assert not thread.is_alive() and outcome
    assert not [p for p in psutil.Process().children(recursive=True)
                if p.pid not in previous and p.name().lower() == "rizin.exe"]


@pytest.fixture
def tab():
    from PySide6.QtWidgets import QApplication
    from analyzer.decompview import DecompileTab
    app = QApplication.instance() or QApplication([])
    widget = DecompileTab()
    yield widget
    widget.dispose()
    widget.deleteLater()
    app.processEvents()


def test_gui_default_display_export_and_stale_reply(tab, tmp_path, monkeypatch):
    from analyzer.decompview import QFileDialog
    assert not hasattr(tab, "mode")
    tab._on_code(tab._request, "int f() { return 1; }\n// WARNING: preserved", "c", "baseline")
    assert tab.btn_export.isEnabled()
    p = tmp_path / "export.c"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(p), ""))
    tab._export()
    assert p.read_text(encoding="utf-8") == tab.code.toPlainText()
    old = tab._request
    tab.set_file(None)
    tab._on_code(old, "STALE", "c", "")
    assert tab.code.toPlainText() == "" and not tab.btn_export.isEnabled()


def test_gui_unified_navigation_stop_and_generations(tab, node, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from analyzer.decompview import NODE_ROLE
    monkeypatch.setattr(tab._native, "render", lambda n, mode, token, preview=None: (mode + n.ref, "c", mode))
    item = tab._add(None, node)
    tab.tree.setCurrentItem(item)
    tab._pending.result(timeout=3)
    QApplication.processEvents()
    assert tab.code.toPlainText() == "improved0x1000"
    for _ in range(30):
        tab._load_code(node)
    tab._pending.result(timeout=3)
    QApplication.processEvents()
    assert tab.code.toPlainText() == controller.IMPROVED + node.ref
    old = tab._request
    tab.stop()
    tab._on_code(old, "STALE", "c", "")
    assert tab.code.toPlainText() == "Анализ остановлен."
    tab._on_functions(tab._run - 1, tab._request, item.data(0, NODE_ROLE), [node], "stale")
    assert item.childCount() == 0


@pytest.mark.parametrize("reason", ["Flow exceeded maximum allowable instructions", "Overlapping input varnodes"])
def test_partial_ghidra_not_passed_to_refinement(node, monkeypatch, reason):
    c = controller.NativeController()
    code = f"// WARNING: Partial result: {reason}\nvoid f() {{ halt_missing(); }}"
    fake = SimpleNamespace(analyzed=True, abort=lambda: None, gui_code=lambda _: (code, ()))
    monkeypatch.setattr(c, "_standard_session", lambda *args: fake)
    monkeypatch.setattr(c, "_try_improve", lambda *args: pytest.fail("partial result must stay intact"))
    text, lang, note = c.render(node, controller.IMPROVED, Cancellation())
    assert text == code and lang == "c" and "Частичный код" in note


def test_preview_is_usable_while_work_is_pending(tab, node, monkeypatch):
    from PySide6.QtWidgets import QApplication
    ready = threading.Event()

    def render(n, mode, token, preview):
        preview("before", "c", "pending")
        ready.set()
        assert token.event.wait(4)
        return "late", "c", "changed"
    monkeypatch.setattr(tab._native, "render", render)
    tab.tree.setCurrentItem(tab._add(None, node))
    assert ready.wait(2)
    QApplication.processEvents()
    assert tab.code.toPlainText() == "before" and tab.btn_export.isEnabled()
    assert not tab.btn_stop.isHidden()
    old = tab._request
    tab.stop()
    tab._pending.result(timeout=3)
    tab._on_preview(old, "stale", "c", "stale")
    QApplication.processEvents()
    assert tab.code.toPlainText() == tab._export_text == "before"
    assert tab.btn_stop.isHidden() and tab.btn_export.isEnabled()


def test_export_captures_visible_version_when_dialog_opens(tab, tmp_path, monkeypatch):
    from analyzer.decompview import QFileDialog
    destination = tmp_path / "out.c"
    tab._on_preview(tab._request, "before", "c", "pending")

    def choose(*args):
        tab._on_code(tab._request, "after", "c", "verified")
        return str(destination), ""
    monkeypatch.setattr(QFileDialog, "getSaveFileName", choose)
    tab._export()
    assert destination.read_bytes() == b"before" and tab.code.toPlainText() == "after"


def test_replaced_image_cannot_use_previous_address(node):
    node.native_sha256 = controller.sha256_file(Path(node.owner))
    Path(node.owner).write_bytes(b"other")
    with pytest.raises(controller.rizin.RizinError, match="изменился"):
        controller.NativeController().render(node, controller.IMPROVED, Cancellation())


def test_x86_skips_private_session_and_worker(monkeypatch):
    api = controller.native_integration
    engine = SimpleNamespace(cmd=lambda _: '{"arch":"x86","bits":32,"class":"PE32"}', abort=lambda: None)
    monkeypatch.setattr(api, "NativeWorker", lambda *a: pytest.fail("worker started"))
    assert api.gui_preflight(engine, 4096, "C", Cancellation()) == "unsupported"


def test_terminal_control_is_not_a_diagnostic():
    display = controller.rizin.with_diagnostics
    assert display("code", "\x1b[2K\r") == "code"
    assert "WARNING: real" in display("code", "\x1b[2K\rWARNING: real")


def test_flow_fallback_then_partial_c_keeps_only_local_warning(node, monkeypatch):
    c = controller.NativeController()

    def gui_code(address):
        if address == 4096:
            return "", ("Ghidra Decompiler Error: Flow exceeded maximum allowable instructions",)
        return "// WARNING: Bad instruction - Truncating control flow here\nhalt_baddata();", ()
    fake = SimpleNamespace(guard=None, analyzed=True, abort=lambda: None, gui_code=gui_code,
                           disassemble=lambda a: "asm", diagnostics="WARNING: bin_file_strings")
    monkeypatch.setattr(c, "_standard_session", lambda *a: fake)
    monkeypatch.setattr(c, "_try_improve", lambda *args: (args[3], "Стандартный."))
    text, lang, note = c.render(node, controller.IMPROVED, Cancellation())
    assert lang == "asm" and text.endswith("asm") and "Flow exceeded" in text and "лимита" in note
    node.ref = "0x2000"
    text, lang, note = c.render(node, controller.IMPROVED, Cancellation())
    assert lang == "c" and "Неполный" in note
    assert text == gui_code(8192)[0] and "Flow exceeded" not in text and "bin_file_strings" not in text
    assert c.render(node, controller.STANDARD, Cancellation())[0] == text


def test_file_messages_and_export_are_separate(tab, node, tmp_path, monkeypatch):
    from analyzer.decompview import QDialog, QFileDialog, QPlainTextEdit
    node.native_sha256 = controller.sha256_file(Path(node.owner))
    text = "WARNING: bin_file_strings: search interval size"
    engine = SimpleNamespace(diagnostics=(text + "\r\n") * 2, abort=lambda: None, close=lambda: None)
    tab._native._engine = engine
    tab._native._image = (node.owner, node.native_sha256)
    monkeypatch.setattr(tab._native, "render", lambda *a, **k: ("void f() {}", "c", "ready"))
    tab.tree.setCurrentItem(tab._add(None, node))
    tab._pending.result(timeout=3)
    tab._on_code(tab._request, "void f() {}", "c", "ready")
    assert not tab.btn_messages.isHidden()
    seen = []
    monkeypatch.setattr(QDialog, "exec", lambda d: seen.append(d.findChild(QPlainTextEdit).toPlainText()))
    tab._show_messages()
    assert seen == ["×2  " + text]
    target = tmp_path / "function.c"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(target), ""))
    tab._export()
    assert target.read_text("utf8") == "void f() {}"
    node.native_sha256 = "b" * 64
    assert not tab._native.file_messages(node)
    tab.set_file(None)
    assert tab.btn_messages.isHidden()


@pytest.mark.parametrize("warning,expected", [
    ("Instruction at (ram,0x21) overlaps instruction at (ram,0x20)", "границы"),
    ("Unable to track spacebase fully for stack", "стек"),
    ("This function may have set the stack pointer", "стек"),
    ("Removing unreachable block", "недостижимые"),
    ("Do nothing block with infinite loop", "цикл"),
    ("Removing arg because it doesn't fit into ProtoModel", "аргументов"),
])
def test_warning_explanations(warning, expected):
    assert expected in controller.warning_note("// WARNING: " + warning)
    assert not controller.warning_note(warning)


def test_home_slot_transport_has_strict_allowlist():
    command = controller.native_integration._home_commands
    v = dict(name="var_8h", type="int64_t", arg=False, storage=dict(type="stack", stack=8))
    assert command(["var_8h"], {"stack": [v]}, 4096) == ["afv- var_8h @ 0x1000"]
    for names in [[], ["var_8h", "var_8h"], ["var_8h;"], ["var_28h"]]:
        with pytest.raises(ValueError):
            command(names, {"stack": [v]}, 4096)
    for changed in [dict(v, arg=True), dict(v, type="double"), dict(v, storage=dict(type="stack", stack=-8))]:
        with pytest.raises(ValueError):
            command(["var_8h"], {"stack": [changed]}, 4096)


@pytest.mark.parametrize("change", ["valid", "use", "duplicated", "return", "store", "signature",
                                    "new-warning", "lost-warning", "offset", "type", "arg", "x86", "pdb"])
def test_only_unused_home_declaration_and_its_warning_can_disappear(change):
    api = controller.native_integration
    exe = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER", api.INTEGRATION_WORKER))
    if not exe.is_file():
        pytest.skip("нужен worker этапа 7")
    warning = "// WARNING: Variable defined which should be unmapped: var_8h\n"
    decl = "    int64_t var_8h;\n"
    candidate = "\n// WARNING: keep\n\nint f(int *p)\n{\n    *p = 1;\n    return 2;\n}\n"
    code = candidate.replace("// WARNING: keep", warning + "// WARNING: keep").replace("    *p", decl + "    *p")
    if change == "use":
        code = code.replace("return 2", "return var_8h")
    if change == "duplicated":
        code = code.replace(warning, warning * 2)
    for key, old, new in [("return", "return 2", "return 0"), ("store", "*p = 1", "*p = 0"),
                          ("signature", "int *p", "long *p"), ("new-warning", "keep", "other"),
                          ("lost-warning", "// WARNING: keep\n", "")]:
        if change == key:
            candidate = candidate.replace(old, new)
    v = dict(name="var_8h", arg=change == "arg", type="int32_t" if change == "type" else "int64_t",
             storage=dict(type="stack", stack=-8 if change == "offset" else 8))
    ctx = dict(binary_sha256="b" * 64, format="pe", language="x86:LE:64:default:windows",
               calling_convention="ms", pdb_loaded=change == "pdb")
    with api.NativeWorker(exe) as worker:
        worker.begin(dict(binary_sha256=ctx["binary_sha256"], architecture="x86",
                          bits=32 if change == "x86" else 64, byte_order="little"))
        args = dict(engine_context=ctx, code=code, bindings={"stack": [v]})
        plan = worker.request("gui_home_slots", **args)
        result = worker.request("gui_home_slots", candidate=candidate, **args)
    assert result["accepted"] is (change == "valid")
    assert bool(plan["names"]) is (change in {"valid", "return", "store", "signature",
                                              "new-warning", "lost-warning"})


@pytest.mark.parametrize("size,signature,enabled", [
    (10 * 1024**2, b"PE\0\0", False), (13037344, b"PE\0\0", True),
    (16 * 1024**2, b"PE\0\0", True), (16 * 1024**2 + 1, b"PE\0\0", False),
    (13037344, b"????", False)])
def test_gui_string_limit_only_for_bounded_pe(tmp_path, size, signature, enabled):
    p = tmp_path / "image"
    with p.open("wb") as stream:
        stream.write(b"MZ" + bytes(58) + (64).to_bytes(4, "little") + signature)
        stream.truncate(size)
    expected = ("str.search.mode=rosections", "search.str.max_region_size=16777216")
    assert controller.rizin.gui_string_settings(p) == (expected if enabled else ())
    assert not set(expected).intersection(controller.BASELINE.settings)


def test_overlapping_inputs_asm_has_own_explanation(node, monkeypatch):
    c = controller.NativeController()
    fake = SimpleNamespace(analyzed=True, abort=lambda: None,
                           gui_code=lambda _: ("", ("Overlapping input varnodes",)),
                           disassemble=lambda _: "ret")
    monkeypatch.setattr(c, "_standard_session", lambda *a: fake)
    text, lang, note = c.render(node, controller.IMPROVED, Cancellation())
    assert lang == "asm" and text.endswith("ret") and "Overlapping input" in text
    assert "пересекающиеся входные" in note and "лимита" not in note


def test_improved_keeps_ambiguity_visible_and_standard_unchanged(node, monkeypatch):
    c = controller.NativeController()
    api = controller.native_integration
    warning = "// WARNING: [rz-ghidra] Removing arg arg_46h because it doesn't fit into ProtoModel\n"
    partial = "// WARNING: Bad instruction - Truncating control flow here\nhalt_baddata();\n"
    monkeypatch.setattr(c, "_baseline", lambda *a: (warning + partial, "c", ""))
    monkeypatch.setattr(c, "_standard_session", lambda *a: SimpleNamespace(analyzed=True, abort=lambda: None))
    monkeypatch.setattr(api, "gui_preflight", lambda *a: "home")
    monkeypatch.setattr(api, "gui_home_result", lambda *a: SimpleNamespace(code=partial))
    value, _, note = c.render(node, controller.IMPROVED, Cancellation())
    assert value == partial and "2 → 1" in note
    assert "Сигнатура не уточнена" in note and "Неполный" in note
    assert c.render(node, controller.STANDARD, Cancellation())[0] == warning + partial


@pytest.mark.parametrize("bits,offset", [(32, 0x46), (64, 0x370)])
def test_rejected_stack_args_preserve_code_and_all_other_diagnostics(bits, offset):
    api = controller.native_integration
    exe = api.INTEGRATION_WORKER
    if not exe.is_file():
        pytest.skip("нужен worker этапа 7")
    name = f"arg_{offset:x}h"
    warning = f"// WARNING: [rz-ghidra] Removing arg {name} because it doesn't fit into ProtoModel\n"
    other = "// WARNING: Control flow encountered bad instruction data\n"
    body = "\nvoid f(int a)\n{\n    halt_baddata();\n}\n"
    code = "\n" + other + warning + body
    candidate = "\n" + other + body
    v = dict(name=name, type=f"int{bits}_t", arg=True, storage=dict(type="stack", stack=offset))
    ctx = dict(binary_sha256="b" * 64, format="pe", language=f"x86:LE:{bits}:default:windows",
               calling_convention="ms" if bits == 64 else "cdecl", pdb_loaded=False, bits=bits)
    with api.NativeWorker(exe) as worker:
        op = api._gui_begin(worker, ctx)
        assert op == "gui_stack_bindings"

        def verify(before=code, after=candidate, variables=None, context=None):
            return worker.request(op, code=before, candidate=after, engine_context=ctx if context is None else context,
                                  bindings={"stack": variables or [v]})
        assert verify() == {"accepted": True, "names": [name]}
        assert verify("\n" + warning + body, body)["accepted"]
        for bad in (candidate.replace("int a", "long a"), candidate.replace("halt_baddata();", "return;"),
                    candidate.replace(other, ""), candidate.replace(other, "// WARNING: other\n")):
            assert not verify(after=bad)["accepted"]
        for bad in (code.replace("int a", f"int {name}"), code.replace(warning, warning * 2),
                    code.replace("[rz-ghidra]", "[other]")):
            assert not verify(before=bad)["names"]
        assert not verify(context=dict(ctx, pdb_loaded=True))["names"]
        assert not verify(context=dict(ctx, calling_convention="unknown"))["names"]
        for rows in ([v, v], [dict(v, storage=dict(type="stack", stack=offset + 1))],
                     [dict(v, arg=False)], [dict(v, type="double")]):
            assert not verify(variables=rows)["names"]
            with pytest.raises(ValueError):
                api._home_commands([name], {"stack": rows}, 4096, bits=bits)
    assert api._home_commands([name], {"stack": [v]}, 4096, bits=bits) == [f"afv- {name} @ 0x1000"]
    with pytest.raises(ValueError):
        api._home_commands([name + ";q"], {"stack": [v]}, 4096, bits=bits)
