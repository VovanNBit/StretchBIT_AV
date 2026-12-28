"""Вкладка «Декомпилятор» анализатора: дерево частей файла (analyzer.unpack) с проверкой
каждой извлечённой части и код выбранной части (analyzer.decompile).

Разбор начинается, когда вкладку впервые открывают для файла (или кнопкой «Разобрать
заново»): у больших установщиков он не бесплатный, а большинству проверок файла не нужен.
"""
from __future__ import annotations

import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from html import escape
from itertools import groupby
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QHBoxLayout, QLabel, QMenu, QPushButton, QSplitter, QTreeWidgetItem,
    QDialog, QPlainTextEdit, QProgressBar, QVBoxLayout, QWidget,
)

from analyzer import decompile, unpack
from analyzer.native_controller import IMPROVED, NativeController
from analyzer.native_export import export_listing
from analyzer.native_tasks import AnalysisCancelled, Cancellation
from analyzer.codeview import CodeEdit, Highlighter
from processmanager.colors import text_color
from ui.widgets import make_tree

NODE_ROLE = Qt.ItemDataRole.UserRole + 1
OVERLAP_WARNING = "// WARNING: [rz-ghidra] Detected overlap for variable "
VISIBLE_OVERLAPS = 5
LEVEL_COLORS = {"clean": (167, 224, 179), "suspicious": (255, 230, 131), "threat": (255, 145, 145)}
LEVEL_LABELS = {"clean": "Проверено, угроз не найдено", "suspicious": "Подозрительно",
                "threat": "Угроза", "error": "Ошибка проверки"}


class _Bridge(QObject):
    progress = Signal(int, str)
    unpacked = Signal(int, object, object)      # номер разбора, корень, итоги проверки
    failed = Signal(int, str)
    code = Signal(int, str, str, str)           # номер запроса, текст, язык, пояснение
    preview = Signal(int, str, str, str)
    functions = Signal(int, int, object, object, str)
    listing_progress = Signal(int, int, int, str)
    listing_finished = Signal(int, str)


class DecompileTab(QWidget):
    def __init__(self):
        super().__init__()
        self._path: Path | None = None
        self._root: unpack.Node | None = None
        self._run = 0                # номер разбора: ответ старого разбора не нужен
        self._request = 0            # номер запроса кода
        self._cancel = threading.Event()
        self._started = False
        self._highlighter = None
        self._native = NativeController()
        self._native_cancel = Cancellation()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="native-gui")
        self._pending = None
        self._function_node = None
        self._disposed = False
        self._export_text = ""
        self._export_lang = ""
        self._preview_request = None
        self._groups = {}
        self._properties: dict[int, QDialog] = {}
        self._folded_blocks = []
        self._exporting = False
        executor = self._executor
        controller = self._native
        self._token_holder = [self._native_cancel]
        holder = self._token_holder
        self.destroyed.connect(lambda: (holder[0].cancel(), controller.clear(),
                                       executor.shutdown(wait=False, cancel_futures=True)))
        self.bridge = _Bridge()
        self.bridge.progress.connect(self._on_progress)
        self.bridge.unpacked.connect(self._on_unpacked)
        self.bridge.failed.connect(self._on_failed)
        self.bridge.code.connect(self._on_code)
        self.bridge.preview.connect(self._on_preview)
        self.bridge.functions.connect(self._on_functions)
        self.bridge.listing_progress.connect(self._on_listing_progress)
        self.bridge.listing_finished.connect(self._on_listing_finished)
        self._items: dict[int, QTreeWidgetItem] = {}   # id(узла) → строка дерева
        self._analyzed: set[int] = set()               # программы, для которых есть функции
        self._build()
        QApplication.instance().aboutToQuit.connect(self.dispose)

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)
        top = QHBoxLayout()
        self.status = QLabel("Откройте файл: здесь появится его устройство — что упаковано "
                             "внутри, и код каждой части.")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.btn_run = QPushButton("Разобрать заново")
        self.btn_run.clicked.connect(lambda: self.start(force=True))
        self.btn_stop = QPushButton("Остановить")
        self.btn_stop.clicked.connect(self.stop)
        self.btn_stop.hide()
        top.addWidget(self.status, 1)
        self.btn_export_all = QPushButton("Все функции в .c…")
        self.btn_export_all.clicked.connect(self._export_all)
        self.btn_export_all.hide()
        top.addWidget(self.btn_export_all)
        self.btn_messages = QPushButton("Диагностика файла…")
        self.btn_messages.setToolTip("Общие сообщения Rizin за время анализа файла")
        self.btn_messages.clicked.connect(self._show_messages)
        self.btn_messages.hide()
        top.addWidget(self.btn_messages)
        top.addWidget(self.btn_stop)
        top.addWidget(self.btn_run)
        layout.addLayout(top)
        self.listing_progress = QProgressBar()
        self.listing_progress.hide()
        layout.addWidget(self.listing_progress)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.tree = make_tree(["Что это"], [180], multi=False, decorated=True)
        self.tree.setExpandsOnDoubleClick(False)
        self.tree.setIndentation(14)
        self.tree.currentItemChanged.connect(self._selected)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(lambda item, _c: self._details(item))
        right = QWidget()
        rbox = QVBoxLayout(right)
        rbox.setContentsMargins(0, 0, 0, 0)
        rbox.setSpacing(4)
        self.note = QLabel()
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setWordWrap(True)
        self.note.hide()
        self.btn_bytecode = QPushButton("Байт-код")
        self.btn_bytecode.setCheckable(True)
        self.btn_bytecode.setToolTip("Python 3.11+ pycdc восстанавливает не целиком: байт-код "
                                     "(pycdas) показывает всю логику")
        self.btn_bytecode.toggled.connect(self._toggle_bytecode)
        self.btn_bytecode.hide()
        self.code = CodeEdit()
        bar = QHBoxLayout()
        self.btn_export = QPushButton("Сохранить код…")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self._export)
        bar.addWidget(self.btn_export)
        self.btn_overlaps = QPushButton()
        self.btn_overlaps.hide()
        self.btn_overlaps.setToolTip("Полный список сохраняется при экспорте независимо от отображения.")
        self.btn_overlaps.clicked.connect(self._toggle_overlaps)
        bar.addWidget(self.btn_overlaps)
        bar.addWidget(self.note, 1)
        bar.addWidget(self.btn_bytecode, 0, Qt.AlignmentFlag.AlignTop)
        rbox.addLayout(bar)
        rbox.addWidget(self.code, 1)
        self.self_notice = QLabel(unpack.SELF_NOTICE)
        self.self_notice.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.self_notice.setWordWrap(True)
        self.self_notice.setMargin(20)
        self.self_notice.hide()
        rbox.addWidget(self.self_notice, 1)
        split.addWidget(self.tree)
        split.addWidget(right)
        split.setCollapsible(1, False)
        split.setSizes([266, 734])
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        layout.addWidget(split, 1)
        self.btn_run.setEnabled(False)

    # ---------- файл и разбор
    def _reset_tree(self) -> None:
        for dialog in list(self._properties.values()):
            dialog.close()
        self._properties.clear()
        self._cancel.set()
        self._run += 1
        self._invalidate()
        self._native.clear()
        self._items.clear()
        self._groups.clear()
        self._analyzed.clear()
        self._root = None
        self.tree.clear()
        self._show("", "", "")
        self.btn_bytecode.hide()
        self.btn_stop.hide()

    def set_file(self, path: Path | None) -> None:
        """Новый файл в анализаторе: прежний разбор больше не нужен."""
        self._reset_tree()
        self._path = path
        self._started = False
        self.btn_run.setEnabled(path is not None)
        self.status.setText("Разбор начнётся, когда откроете вкладку." if path else "")
        if self.isVisible():
            self.start()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._started:
            self.start()

    def start(self, force: bool = False) -> None:
        if self._path is None or (self._started and not force):
            return
        self._reset_tree()
        self._cancel = threading.Event()
        self._started = True
        self.status.setText(f"Разбираю {self._path.name}...")
        self.btn_stop.show()
        self.btn_run.setEnabled(False)
        from diag import features
        run = features.begin("analyzer.decompile")
        run.step("разбор файла")  # имя шага одно для любых файлов: эталон сверяет шаги
        run.fact("type", self._path.suffix.lower() or "без расширения")
        threading.Thread(target=self._job, args=(self._run, self._path, self._cancel),
                         daemon=True, name="decompile").start()

    def _job(self, run: int, path: Path, cancel: threading.Event) -> None:
        def progress(text):
            self.bridge.progress.emit(run, text)
        try:
            root = unpack.unpack(path, cancel, progress)
            progress(f"Проверяю извлечённое: {len(root.files())} файлов...")
            counts = unpack.check_tree(root, cancel, progress)
        except Exception as e:
            self.bridge.failed.emit(run, f"{type(e).__name__}: {e}")
            return
        self.bridge.unpacked.emit(run, root, counts)

    def _on_progress(self, run: int, text: str) -> None:
        if run == self._run:
            self.status.setText(text)

    def _on_failed(self, run: int, text: str) -> None:
        if run != self._run:
            return
        from diag import features
        features.end_if_active("analyzer.decompile", False, error=text)
        self.btn_stop.hide()
        self.btn_run.setEnabled(True)
        self.status.setText(f"Разобрать не удалось: {text}")

    def _on_unpacked(self, run: int, root: unpack.Node, counts: dict) -> None:
        if run != self._run:
            return
        from diag import features
        self._root = root
        self.btn_stop.hide()
        if root.kind == "self":
            self._path = None
            self.btn_run.setEnabled(False)
            self.status.setText("Результаты антивирусной проверки доступны на вкладке «Проверка».")
            self.tree.setCurrentItem(self._add(None, root))
            features.end_if_active("analyzer.decompile", True, files=0, checked=0)
            return
        self.btn_run.setEnabled(True)
        item = self._add(None, root)
        item.setExpanded(True)
        for i in range(item.childCount()):
            item.child(i).setExpanded(item.childCount() <= 4 and self._node(item.child(i)).kind != "nativeaot")
        self.tree.setCurrentItem(item)
        files = counts.get("files", 0)
        parts = [f"Частей: {sum(1 for _ in root.walk()) - 1}", f"извлечено файлов: {files}"]
        if counts.get("threat"):
            parts.append(f"угроз: {counts['threat']}")
        if counts.get("suspicious"):
            parts.append(f"подозрительных: {counts['suspicious']}")
        errors = counts.get("error", 0)
        checked = sum(counts.get(level, 0) for level in ("clean", "threat", "suspicious"))
        if errors:
            parts.append(f"ошибок: {errors}")
        if checked < files:
            parts.append(f"проверено: {checked} из {files}")
        if files and counts.get("clean") == files and not errors and not self._cancel.is_set():
            parts.append("все чистые")
        if self._cancel.is_set():
            parts.append("разбор остановлен")
        self.status.setText(", ".join(parts))
        features.end_if_active("analyzer.decompile", checked == files and not self._cancel.is_set(),
                               files=files, checked=checked, errors=errors,
                               threats=counts.get("threat", 0))

    def _add(self, parent: QTreeWidgetItem | None, node: unpack.Node) -> QTreeWidgetItem:
        item = QTreeWidgetItem([node.name])
        item.setData(0, NODE_ROLE, node)
        self._items[id(node)] = item
        status = LEVEL_LABELS.get(node.level, "Без проверки")
        description = [node.name, unpack.KIND_TEXT.get(node.kind, node.kind), status, node.verdict, node.note]
        item.setToolTip(0, "<qt>" + "<br>".join(escape(v) for v in description if v) + "</qt>")
        item.setData(0, Qt.ItemDataRole.AccessibleDescriptionRole, status)
        if node.kind in ("pyinstaller", "dotnet", "upx") or "Main" in node.name or \
                node.note.startswith("Скрипт"):        # точки входа PyInstaller
            font = QFont(item.font(0))
            font.setBold(True)
            item.setFont(0, font)
        rgb = LEVEL_COLORS.get(node.level)
        if rgb:
            item.setBackground(0, QBrush(QColor(*rgb)))
            item.setForeground(0, QBrush(text_color(rgb)))
        if parent is None:
            self.tree.addTopLevelItem(item)
        else:
            parent.addChild(item)
        for child in node.children:
            self._add(item, child)
        return item

    # ---------- код выбранной части
    def _node(self, item) -> unpack.Node | None:
        return item.data(0, NODE_ROLE) if item is not None else None

    def _selected(self, item, _previous=None) -> None:
        node = self._node(item)
        if node is None:
            self._invalidate()
            return
        is_python = node.lang == "python" and bool(node.path)
        self.btn_bytecode.blockSignals(True)
        self.btn_bytecode.setChecked(False)
        self.btn_bytecode.blockSignals(False)
        self.btn_bytecode.setVisible(is_python)
        self._load_code(node)

    def _toggle_bytecode(self, on: bool) -> None:
        node = self._node(self.tree.currentItem())
        if node is not None:
            if on:
                self._bytecode(node)
            else:
                self._load_code(node)

    def _load_code(self, node: unpack.Node) -> None:
        self._invalidate()
        if node.kind == "self":
            self._show("", "", "")
            self.code.hide()
            self.btn_export.hide()
            self.self_notice.show()
            return
        if node.kind == "aot_scope":
            self._show("Читаю метаданные NativeAOT…", "", "")
            self._pending = self._executor.submit(self._code_job, self._request, node)
            return
        if node.lang == "native" and node.path and id(node) not in self._analyzed:
            self._analyzed.add(id(node))
            self._show(decompile.describe(node) + "\n\nИщу функции (rizin, анализ один раз на "
                       "файл; у больших программ — до нескольких минут)...", "", "")
            self.btn_stop.show()
            self._function_node = node
            self._pending = self._executor.submit(
                self._functions_job, self._run, self._request, node, self._native_cancel)
            return
        if (node.lang in ("python", "java", "csharp") and (node.path or node.owner)) or \
                node.kind == "function":
            self._show("Восстанавливаю код...", "", "")
            if node.kind == "function":
                self.btn_stop.show()
                self._pending = self._executor.submit(
                    self._native_job, self._request, node, IMPROVED, self._native_cancel)
            else:
                threading.Thread(target=self._code_job, args=(self._request, node), daemon=True,
                                 name="decompile-code").start()
        else:
            self._show(*decompile.decompile(node))
            self._refresh_export_all()

    def _code_job(self, request: int, node: unpack.Node, bytecode: bool = False) -> None:
        try:
            if bytecode:
                text, lang, note = decompile.python_bytecode(Path(node.path))
            else:
                text, lang, note = decompile.decompile(node)
        except Exception as e:
            text, lang, note = f"Ошибка: {type(e).__name__}: {e}", "", ""
        self.bridge.code.emit(request, text, lang, note)

    def _functions_job(self, run, request, node: unpack.Node, cancel) -> None:
        try:
            nodes, summary = self._native.functions(node, cancel)
        except Exception as e:
            nodes, summary = [], f"Анализ функций не удался: {type(e).__name__}: {e}"
        if not cancel.event.is_set() and not self._disposed:
            self.bridge.functions.emit(run, request, node, nodes, summary)

    def _on_functions(self, run, request, node: unpack.Node, nodes: list, summary: str) -> None:
        if run != self._run or request != self._request or self._disposed:
            return
        self.btn_stop.hide()
        self._refresh_messages()
        self._function_node = None
        item = self._items.get(id(node))
        if item is None:                   # файл в анализаторе уже другой
            return
        if nodes:
            group = unpack.Node(f"Функции ({len(nodes)})", "folder",
                                note="Код каждой функции на C — декомпилятор Ghidra")
            group.children = nodes
            self._groups[id(node)] = self._groups[id(group)] = group
            index = next((i + 1 for i, child in enumerate(node.children) if child.kind == "nativeaot"), 0)
            node.children.insert(index, group)
            group_item = self._add(None, group)
            self.tree.takeTopLevelItem(self.tree.indexOfTopLevelItem(group_item))
            item.insertChild(index, group_item)
            group_item.setExpanded(True)
            item.setExpanded(True)
        else:
            self._analyzed.discard(id(node))
        if self._node(self.tree.currentItem()) is node:
            self._show(decompile.describe(node) + "\n\n" + summary +
                       ("\nВыберите функцию в дереве: первыми — точка входа и main."
                        if nodes else ""), "", "")
        self._refresh_export_all()

    def _on_code(self, request: int, text: str, lang: str, note: str) -> None:
        if request == self._request and not self._disposed:
            self.btn_stop.hide()
            self._refresh_messages()
            if self._preview_request == request and text == self._export_text and lang == self._export_lang:
                # Не сбрасывать выделение и прокрутку при отказе от изменения.
                self.note.setText(note)
                self.note.setVisible(bool(note))
            else:
                self._show(text, lang, note)
            self._preview_request = None
            self._refresh_export_all()

    def _on_preview(self, request, text, lang, note):
        if request == self._request and not self._disposed:
            self._preview_request = request
            self._refresh_messages()
            self._show(text, lang, note)

    def _refresh_messages(self):
        node = self._node(self.tree.currentItem())
        self.btn_messages.setVisible(bool(self._native.file_messages(node)))

    def _show_messages(self):
        node = self._node(self.tree.currentItem())
        text = self._native.file_messages(node)
        if not text:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Диагностика файла · Rizin")
        dialog.resize(780, 430)
        box = QVBoxLayout(dialog)
        message = "Сообщения всей сессии. Они могут относиться к другим функциям."
        if "bin_file_strings: search interval size" in text:
            message += (" Часть файла превышает лимит поиска строк. В этой области возможны "
                        "пропуски строк. Это ограничение не запрещает декомпиляцию.")
        label = QLabel(message)
        label.setWordWrap(True)
        box.addWidget(label)
        log = QPlainTextEdit()
        log.setReadOnly(True)
        lines = []
        for line, copies in groupby(text.splitlines()):
            count = sum(1 for _ in copies)
            lines.append(line if count == 1 else f"×{count}  {line}")
        log.setPlainText("\n".join(lines))
        box.addWidget(log)
        box.addWidget(QLabel("Повторы подряд обозначены знаком ×."))
        dialog.exec()
        dialog.deleteLater()

    def _show(self, text: str, lang: str, note: str) -> None:
        if self._highlighter is not None:
            self._highlighter.setDocument(None)
            self._highlighter.deleteLater()
            self._highlighter = None
        self.code.setPlainText(text)
        self._folded_blocks = []
        if lang and OVERLAP_WARNING in text:
            count = 0
            block = self.code.document().begin()
            while block.isValid():
                count = count + 1 if block.text().lstrip().startswith(OVERLAP_WARNING) else 0
                if count > VISIBLE_OVERLAPS:
                    self._folded_blocks.append(block)
                block = block.next()
        self.btn_overlaps.setVisible(bool(self._folded_blocks))
        if self._folded_blocks:
            self._set_folded(True)
        self._export_text = text if lang else ""
        self._export_lang = lang
        self.btn_export.setEnabled(bool(self._export_text))
        if lang:
            self._highlighter = Highlighter(self.code.document(), lang)
        self.note.setText(note)
        self.note.setVisible(bool(note))

    def _toggle_overlaps(self):
        if self._folded_blocks:
            self._set_folded(self._folded_blocks[0].isVisible())

    def _set_folded(self, folded):
        # Сворачиваем только в редакторе. Нумерация, копирование и экспорт остаются полными.
        for block in self._folded_blocks:
            block.setVisible(not folded)
            block.setLineCount(0 if folded else 1)
        doc = self.code.document()
        doc.markContentsDirty(0, doc.characterCount())
        self.code.viewport().update()
        self.btn_overlaps.setText(f"Показать ещё {len(self._folded_blocks)}" if folded
                                  else "Свернуть предупреждения")

    # ---------- меню
    def _menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        node = self._node(item)
        if node is None:
            return
        menu = QMenu(self)
        menu.addAction("Свойства", lambda: self._details(item))
        if node.path and node.kind != "root":
            menu.addAction("Открыть в анализаторе", lambda: self._open(node))
            menu.addAction("Сохранить файл как...", lambda: self._save(node))
            menu.addAction("Показать в проводнике", lambda: self._reveal(node))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _details(self, item) -> None:
        node = self._node(item)
        if node is None:
            return
        from ui.details import show_details
        key = id(node)
        dialog = self._properties.get(key)
        if dialog is not None:
            if dialog.isMinimized():
                dialog.showNormal()
            dialog.raise_()
            dialog.activateWindow()
            return
        rows = [("Часть файла", node.name), ("Что это", unpack.KIND_TEXT.get(node.kind, node.kind)),
                ("Размер", f"{node.size:,} байт".replace(",", " ") if node.size else ""),
                ("Пояснение", node.note), ("Адрес" if node.kind == "function" else "Тип .NET", node.ref),
                ("Извлечён в", node.path)]
        check = [("Часть файла", node.name), ("Результат", LEVEL_LABELS.get(node.level, "Без проверки"))]
        if node.verdict and node.level != "clean":
            check.append(("Подробности", node.verdict))
        actions = []
        if node.path and node.kind != "root":
            actions = [("Открыть в анализаторе", lambda: self._open(node)),
                       ("Показать в проводнике", lambda: self._reveal(node))]
        dialog = show_details(self, "Свойства", rows, actions, check_rows=check)
        self._properties[key] = dialog
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.finished.connect(lambda: self._properties.pop(key, None))

    def _open(self, node: unpack.Node) -> None:
        from ui.details import main_window
        window = main_window()
        if window is not None:
            window.open_analyzer(node.path)

    def _save(self, node: unpack.Node) -> None:
        target, _ = QFileDialog.getSaveFileName(self, "Сохранить извлечённый файл",
                                                Path(node.path).name)
        if target:
            shutil.copyfile(node.path, target)

    def _reveal(self, node: unpack.Node) -> None:
        from processmanager.system import open_in_explorer
        open_in_explorer(node.path)

    def _bytecode(self, node: unpack.Node) -> None:
        self._invalidate()
        self._show("Читаю байт-код...", "", "")
        threading.Thread(target=self._code_job, args=(self._request, node, True),
                          daemon=True).start()

    def _invalidate(self):
        self._request += 1
        if not self.self_notice.isHidden():
            self.self_notice.hide()
            self.code.show()
            self.btn_export.show()
        if self._exporting:
            self._set_exporting(False)
        self.btn_export_all.hide()
        self.btn_messages.hide()
        self._preview_request = None
        self.btn_stop.hide()
        self._native_cancel.cancel()
        self._native_cancel = Cancellation()
        self._token_holder[0] = self._native_cancel
        if self._function_node is not None:
            self._analyzed.discard(id(self._function_node))
            self._function_node = None
        if self._pending is not None:
            self._pending.cancel()
        self._export_text = ""
        self.btn_export.setEnabled(False)

    def stop(self):
        if self._exporting and not self._disposed:
            self.status.setText("Останавливаю экспорт…")
            self._native_cancel.cancel()
            return
        self._cancel.set()
        keep = self._preview_request == self._request
        text = self._export_text
        self._invalidate()
        if keep:
            self._export_text = text
            self._refresh_messages()
            self.btn_export.setEnabled(bool(text))
            self.note.setText("Уточнение остановлено. Сохранён код Ghidra.")
        else:
            self._show("Анализ остановлен.", "", "")
        self._refresh_export_all()

    def dispose(self):
        if self._disposed:
            return
        self._disposed = True
        for dialog in list(self._properties.values()):
            dialog.close()
        self.stop()
        self._run += 1
        self._native.clear()
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _native_job(self, request, node, mode, cancel):
        def preview(*value):
            cancel.check()
            if not self._disposed:
                self.bridge.preview.emit(request, *value)
        try:
            value = self._native.render(node, mode, cancel, preview=preview)
        except AnalysisCancelled:
            return
        except Exception as exc:
            value = (f"Ошибка: {type(exc).__name__}: {exc}", "", "")
        if not cancel.event.is_set() and not self._disposed:
            self.bridge.code.emit(request, *value)

    def _export(self):
        if not self._export_text:
            return
        text = self._export_text
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить показанный код", "function." + ("c" if self._export_lang == "c" else "txt"))
        if target:
            try:
                Path(target).write_text(text, encoding="utf-8", newline="")
            except OSError as exc:
                self.note.setText(f"Не удалось сохранить код. {exc}")
                self.note.show()

    def _selected_group(self):
        item = self.tree.currentItem()
        node = self._node(item)
        if node is not None and node.kind == "function":
            node = self._node(item.parent())
        return self._groups.get(id(node))

    def _refresh_export_all(self):
        group = self._selected_group()
        self.btn_export_all.setVisible(group is not None)
        if group is not None:
            self.btn_export_all.setToolTip(
                f"Сохранить все функции ({len(group.children)}), включая ещё не открытые. "
                "Если C недоступен, в комментариях останется ассемблер или причина отказа. "
                "Обработка больших программ может занять несколько часов.")

    def _set_exporting(self, active):
        self._exporting = active
        self.tree.setEnabled(not active)
        self.btn_run.setEnabled(not active and self._path is not None)
        self.btn_export.setEnabled(not active and bool(self._export_text))
        self.btn_export_all.setEnabled(not active)
        self.btn_stop.setVisible(active)
        self.listing_progress.setVisible(active)

    def _export_all(self):
        group = self._selected_group()
        if self._disposed or self._exporting or group is None or not group.children:
            return
        request = self._request
        mode = IMPROVED
        nodes = tuple(group.children)
        name = Path(nodes[0].owner).name
        target, _ = QFileDialog.getSaveFileName(
            self, f"Все функции ({len(nodes)})", name + ".c", "Листинг C (*.c)")
        if not target or request != self._request or self._disposed or group is not self._selected_group():
            return
        path = Path(target)
        if not path.suffix:
            path = path.with_suffix(".c")
            if path.exists():
                self.status.setText("Файл уже существует. Выберите его с расширением .c для подтверждения замены.")
                return
        self._request += 1
        self._native_cancel = Cancellation()
        self._token_holder[0] = self._native_cancel
        self.status.setText(f"Экспортирую {name}")
        self.listing_progress.setRange(0, len(nodes))
        self.listing_progress.setFormat("Подготовка…")
        self.listing_progress.setValue(0)
        self._set_exporting(True)
        self._pending = self._executor.submit(self._listing_job, self._request, nodes, mode, path,
                                              self._path, self._native_cancel)

    def _listing_job(self, request, nodes, mode, path, original, cancel):
        last = 0.0
        def progress(index, total, address):
            nonlocal last
            now = time.monotonic()
            if index in (1, total) or now - last >= 0.1:
                self.bridge.listing_progress.emit(request, index, total, address)
                last = now
        try:
            result = export_listing(self._native, nodes, mode, path, cancel, progress, original=original)
            message = f"Сохранено в {result.path.name}. {result.summary()}"
        except Exception as exc:
            if cancel.event.is_set():
                message = "Экспорт остановлен. Файл назначения не изменён."
            else:
                message = f"Не удалось сохранить листинг. {getattr(exc, 'message', str(exc))}"
        if not self._disposed:
            self.bridge.listing_finished.emit(request, message)

    def _on_listing_progress(self, request, index, total, address):
        if self._exporting and request == self._request and not self._native_cancel.event.is_set():
            self.listing_progress.setFormat(f"Функция {index} из {total}  ·  {address}")
            self.listing_progress.setValue(index - 1)

    def _on_listing_finished(self, request, message):
        if self._exporting and request == self._request and not self._disposed:
            self._set_exporting(False)
            self._refresh_messages()
            self.status.setText(message)
