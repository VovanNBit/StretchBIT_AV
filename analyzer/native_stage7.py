"""Изолированное окно/проверка тестовой сборки без служб, сканов и userdata."""
import json
import os
from pathlib import Path
import sys
import tempfile


def main(argv):
    from diag.edition import is_test
    if not is_test():
        return 2
    os.environ.setdefault("STRETCHBIT_CONFIG_DIR", tempfile.mkdtemp(prefix="sbit-native-config-"))
    os.environ.setdefault("STRETCHBIT_SEAL_DIR", tempfile.mkdtemp(prefix="sbit-native-seal-"))
    from PySide6.QtWidgets import QApplication, QFileDialog, QVBoxLayout, QWidget
    from analyzer.decompview import DecompileTab
    from analyzer.native_controller import IMPROVED, STANDARD
    from analyzer.unpack import Node
    app = QApplication.instance() or QApplication([])
    if argv[1] == "--native-stage7-check":
        if len(argv) != 5:
            return 2
        path, address, output = Path(argv[2]).resolve(), int(argv[3], 0), Path(argv[4]).resolve()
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
            item = next(i for i in tab._items.values() if i.data(0, NODE_ROLE).ref == hex(address))
            for mode in (STANDARD, IMPROVED):
                if mode == STANDARD:
                    tab.tree.setCurrentItem(item)
                else:
                    tab.mode.setCurrentIndex(tab.mode.findData(mode))
                wait_for_tab()
                assert tab.btn_export.isEnabled() and tab._export_text == tab.code.toPlainText()
                results[mode] = {"text": tab._export_text, "language": tab._export_lang,
                                 "note": tab.note.text()}
            assert events == ([results[STANDARD]["text"]] if results[STANDARD]["language"] == "c" else [])
            with output.open("x", encoding="utf-8") as stream:
                json.dump({"frozen": getattr(sys, "frozen", False), "preview": bool(events),
                           "session_messages": not tab.btn_messages.isHidden(),
                           "worker": INTEGRATION_WORKER.name, "results": results},
                          stream, ensure_ascii=False, indent=2)
        finally:
            tab.dispose()
        return 0
    window = QWidget()
    window.setWindowTitle("StretchBIT — этап 7: сравнение декомпиляции (без сканирования)")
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
