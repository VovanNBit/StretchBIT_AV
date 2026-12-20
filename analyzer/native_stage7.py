"""Автопроверка декомпилятора без служб и сканов. Отдельное окно только в Test."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile


def main(argv):
    from diag.edition import is_test
    if argv[1] != "--decompiler-check" and not is_test():
        return 2
    if argv[1] == "--decompiler-check" and len(argv) != 5:
        return 2
    with ExitStack() as stack:
        for name, prefix in (("STRETCHBIT_CONFIG_DIR", "sbit-native-config-"),
                             ("STRETCHBIT_SEAL_DIR", "sbit-native-seal-")):
            if name not in os.environ:
                os.environ[name] = stack.enter_context(tempfile.TemporaryDirectory(prefix=prefix))
                stack.callback(os.environ.pop, name, None)
        return _run(argv)


def _run(argv):
    from diag.edition import edition
    from PySide6.QtWidgets import QApplication, QFileDialog, QVBoxLayout, QWidget
    from analyzer.decompview import DecompileTab
    from analyzer.native_controller import IMPROVED
    from analyzer.unpack import Node
    app = QApplication.instance() or QApplication([])
    if argv[1] in ("--native-stage7-check", "--decompiler-check"):
        if len(argv) != 5:
            return 2
        path, output = Path(argv[2]).resolve(), Path(argv[4]).resolve()
        addresses = list(dict.fromkeys(int(a, 0) for a in argv[3].split(",")))
        if not 1 <= len(addresses) <= 256 or output.suffix.lower() != ".json" or output.exists():
            return 2
        from analyzer.native_export import export_listing
        from analyzer.native_tasks import Cancellation
        import time
        from analyzer.native_integration import INTEGRATION_WORKER
        from analyzer.native_worker import NativeWorker
        from analyzer.decompview import NODE_ROLE
        with NativeWorker(INTEGRATION_WORKER) as worker:
            worker.request("ping")
        tab = DecompileTab()
        results = {}
        events = []
        tab.bridge.preview.connect(lambda *args: events.append(args[1]))

        def wait_for_tab():
            deadline = time.monotonic() + 180
            while not tab._pending.done():
                app.processEvents()
                if time.monotonic() > deadline:
                    raise TimeoutError("Анализ не завершился")
                time.sleep(0.005)
            tab._pending.result()
            app.processEvents()

        try:
            root = Node(path.name, "pe", path=str(path), lang="native")
            tab.tree.setCurrentItem(tab._add(None, root))
            wait_for_tab()
            nodes = []
            if not tab._native._engine.recovery:
                raise RuntimeError("Восстановление не включено")
            for address in addresses:
                item = next(i for i in tab._items.values() if i.data(0, NODE_ROLE).ref == hex(address))
                nodes.append(item.data(0, NODE_ROLE))
                events.clear()
                tab.tree.setCurrentItem(item)
                wait_for_tab()
                if not tab.btn_export.isEnabled() or tab._export_text != tab.code.toPlainText():
                    raise RuntimeError("Текст редактора расходится с экспортом")
                results[hex(address)] = {"text": tab._export_text, "language": tab._export_lang,
                                         "note": tab.note.text(), "preview": events[:1]}
            with tempfile.TemporaryDirectory() as tmp:
                listing = export_listing(tab._native, tuple(nodes), IMPROVED, Path(tmp) / "check.c",
                                         Cancellation(), lambda *_: None)
                saved = listing.path.read_text(encoding="utf-8")
                if any(r["language"] == "c" and r["text"] not in saved for r in results.values()):
                    raise RuntimeError("Листинг расходится с отображённым текстом")
            with output.open("x", encoding="utf-8") as stream:
                json.dump({"frozen": getattr(sys, "frozen", False), "edition": edition(),
                           "listing": listing.summary(), "functions": len(root.children[0].children),
                           "session_messages": not tab.btn_messages.isHidden(),
                           "worker": INTEGRATION_WORKER.name, "results": results},
                          stream, ensure_ascii=False, indent=2)
        finally:
            tab.dispose()
        return 0
    window = QWidget()
    window.setWindowTitle("StretchBIT — проверка декомпиляции (без сканирования)")
    window.resize(1400, 850)
    layout = QVBoxLayout(window)
    from PySide6.QtWidgets import QPushButton
    button = QPushButton("Открыть бинарный файл…")
    tab = DecompileTab()
    tab.btn_run.hide()
    layout.addWidget(button)
    layout.addWidget(tab)
    def open_file():
        file, _ = QFileDialog.getOpenFileName(window, "Выберите бинарный файл")
        if not file:
            return
        tab._reset_tree()
        tab._path = None
        tab._started = True
        node = Node(Path(file).name, "pe", path=file, lang="native")
        tab.tree.setCurrentItem(tab._add(None, node))
        tab.status.setText(file + " — файл не запускается и не сканируется")
        tab.btn_run.hide()
    button.clicked.connect(open_file)
    app.aboutToQuit.connect(tab.dispose)
    window.show()
    return app.exec()
