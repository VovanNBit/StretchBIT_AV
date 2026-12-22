"""Сканирование папки: файлы и папки этого уровня, проверка каждого файла движком, действия
по правой кнопке и свойства папки. Вложенная папка до 16 МБ проверяется целиком (со всеми
файлами внутри); у более тяжёлой подсчёт останавливается, как только она перевалила за 16 МБ
(в столбце размера — «> 16 МБ»), и она не проверяется."""
import os
import queue
import threading
import time
from pathlib import Path

from PySide6.QtCore import QMimeData, QObject, Qt, QUrl, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QDialog, QHeaderView, QHBoxLayout, QInputDialog, QMenu,
    QMessageBox, QProgressBar, QPushButton, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from analyzer import fileops
from quarantine import NeedAdmin
from processmanager.memscan import get_rules
from scanner import pool as scan_pool
from scanner.hashing import load_all_signatures
from scanner.whitelist import trusted_hashes
from ui import cards
from ui.icons import icon
from ui.widgets import item_less

SIG_DIR = Path(__file__).resolve().parent.parent / "signatures"
PATH_ROLE = Qt.ItemDataRole.UserRole + 1
SORT_ROLE = Qt.ItemDataRole.UserRole + 2
IS_DIR_ROLE = Qt.ItemDataRole.UserRole + 3
LEVEL_ROLE = Qt.ItemDataRole.UserRole + 4
COLORS = {"threat": "#df625c", "suspicious": "#d89229", "error": "#cd8030", "clean": "#3eaa72"}
COLUMNS = ["Название", "Тип", "Размер", "Изменён", "Проверка", "Подробности"]
DIR_LIMIT = 16 * 1024 ** 2  # вложенная папка тяжелее — не проверяется (и не досчитывается)
LIMIT_TEXT = "16 МБ"


class _Bridge(QObject):
    checked = Signal(int, object)           # номер запроса, [(путь, уровень, текст)]
    dir_size = Signal(int, str, object, int, bool)  # запрос, папка, размер, файлов, открылась
    dir_state = Signal(int, str, str, str, str)     # запрос, папка, уровень, текст, подсказка
    finished = Signal(int, int, int, int, str)  # запрос, угроз, подозрительных, ошибок файлов, сбой
    advanced = Signal(int, int)             # номер запроса, проверено ещё файлов во вложенных
    props = Signal(int, object)             # номер запроса, свойства папки
    item_props = Signal(str, object)        # заголовок окна, свойства файла или папки


class _Item(QTreeWidgetItem):
    """Папки выше файлов при сортировке по любому столбцу и в обе стороны; размер и время
    сортируются как числа."""
    def __lt__(self, other):
        tree = self.treeWidget()
        a_dir, b_dir = bool(self.data(0, IS_DIR_ROLE)), bool(other.data(0, IS_DIR_ROLE))
        if a_dir != b_dir:
            ascending = tree is None or tree.header().sortIndicatorOrder() == Qt.SortOrder.AscendingOrder
            return a_dir if ascending else b_dir
        return item_less(self, other, SORT_ROLE)


def rules_and_bases():
    """Базы загружаются один раз за запуск (правила кэширует memscan)."""
    global _bases
    if _bases is None:
        _bases = (load_all_signatures(SIG_DIR), get_rules("all"))
    return _bases[0], _bases[1], trusted_hashes()


_bases = None
SCAN_WORKERS = max(2, min(8, (os.cpu_count() or 4)))  # потоков для разбора срабатываний
BATCH_SECONDS = 0.15  # результаты уходят в интерфейс пачками: таблица не дёргается на каждом файле


def reset_bases() -> None:
    """Базы обновились: при следующей проверке загрузить их заново."""
    global _bases
    _bases = None


def classify(reason: str | None) -> tuple[str, str]:
    """(уровень, текст) по ответу движка."""
    if not reason:
        return "clean", "Чисто"
    if reason.startswith("Heuristic"):
        return "suspicious", "Подозрительно: " + reason.removeprefix("Heuristic: ")
    if reason.startswith("YARA (инструмент): "):
        return "suspicious", "Инструмент: YARA: " + reason.removeprefix("YARA (инструмент): ")
    if reason.startswith("YARA (слабое): "):  # engine.WEAK_PREFIX: инструмент, нежелательное
        return "suspicious", "Подозрительно: YARA: " + reason.removeprefix("YARA (слабое): ")
    if reason.startswith("YARA (проверить): "):  # engine.CHECK_PREFIX: только вторая очередь
        return "suspicious", ("Проверить: YARA (вторая очередь): "
                              + reason.removeprefix("YARA (проверить): "))
    if reason.startswith("hash match"):
        return "threat", "Угроза: хэш в базе сигнатур" + reason.removeprefix("hash match")
    return "threat", "Угроза: " + reason


def _props_dialog(parent, title: str, rows: list[tuple[str, str]]) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.resize(720, 360)
    box = QVBoxLayout(dialog)
    tree = QTreeWidget()
    tree.setHeaderLabels(["Свойство", "Значение"])
    tree.setRootIsDecorated(False)
    tree.setColumnWidth(0, 170)
    for key, value in rows:
        item = QTreeWidgetItem([key, value])
        item.setToolTip(1, value)
        tree.addTopLevelItem(item)
    box.addWidget(tree, 1)
    copy = QPushButton("Копировать")
    copy.clicked.connect(lambda: QApplication.clipboard().setText(
        "\n".join(f"{k}: {v}" for k, v in rows)))
    box.addWidget(copy, 0, Qt.AlignmentFlag.AlignLeft)
    dialog.show()


class FolderView(QWidget):
    scan_file = Signal(str)        # «Сканировать» файл: подробный анализ
    scan_folder = Signal(str)      # «Сканировать» вложенную папку
    status = Signal(str, int)
    quarantine_changed = Signal()
    journal_changed = Signal()
    journal_requested = Signal(str, str)
    scan_done = Signal()

    def __init__(self):
        super().__init__()
        self.folder: str | None = None
        self._request = 0
        self._cancel = threading.Event()
        self._items: dict[str, _Item] = {}
        self.bridge = _Bridge()
        self.bridge.checked.connect(self._on_checked)
        self.bridge.dir_size.connect(self._on_dir_size)
        self.bridge.dir_state.connect(self._on_dir_state)
        self.bridge.finished.connect(self._on_finished)
        self.bridge.advanced.connect(self._on_advanced)
        self.bridge.props.connect(self._on_props)
        self.bridge.item_props.connect(lambda title, rows: _props_dialog(self, title, rows))

        layout = cards.layout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        journal = cards.button("Показать в журнале")
        journal.clicked.connect(lambda: self.journal_requested.emit(self.folder, self.summary.text()))
        self.banner = cards.Banner(journal)
        self.banner.layout().setContentsMargins(12, 6, 12, 6)
        self.summary = self.banner.detail
        self.banner.hide()
        layout.addWidget(self.banner)
        # на время проверки вместо строки-итога — шкала: сколько файлов проверено из
        # известных (файлы вложенных папок добавляются, как только посчитан их размер)
        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        self.progress.setMinimumHeight(28)
        self.progress.hide()
        layout.addWidget(self.progress)
        self._done = self._total = self._dirs_pending = 0

        self.count_label = cards.label("", "badge")
        frame, box, _ = cards.card("Содержимое папки", self.count_label)
        box.setContentsMargins(10, 7, 10, 8)
        box.setSpacing(2)
        layout.addWidget(frame, 1)
        self.tabs = QTabWidget()
        results = QWidget()
        files_layout = QVBoxLayout(results)
        files_layout.setContentsMargins(0, 6, 0, 0)
        files_layout.setSpacing(6)
        row = QHBoxLayout()
        self.search = cards.search("Поиск по имени файла или результату")
        self.hits_only = QCheckBox("Только срабатывания")
        refresh = cards.button("Обновить", "refresh")

        def refresh_folder():
            if self.folder:
                self.scan_folder.emit(self.folder)

        refresh.clicked.connect(refresh_folder)
        row.addWidget(self.search, 1)
        row.addWidget(self.hits_only)
        row.addWidget(refresh)
        files_layout.addLayout(row)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(COLUMNS)
        self.tree.setRootIsDecorated(False)
        self.tree.setUniformRowHeights(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.setStyleSheet("QTreeWidget::item { padding: 5px 5px; }")
        self.tree.setSortingEnabled(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        header = self.tree.header()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for i, width in enumerate((166, 106, 79, 132, 145)):
            self.tree.setColumnWidth(i, width)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(self._double_clicked)
        files_layout.addWidget(self.tree, 1)
        footer = QHBoxLayout()
        footer.addWidget(cards.label("Двойной щелчок открывает файл в анализаторе или переходит в папку.",
                                     "hint", True), 1)
        self.btn_analyze = cards.button("Открыть в анализаторе", "search")
        self.btn_analyze.setEnabled(False)
        self.btn_analyze.clicked.connect(self._analyze_selection)
        self.tree.itemSelectionChanged.connect(self._selection_changed)
        footer.addWidget(self.btn_analyze)
        files_layout.addLayout(footer)
        self.tabs.addTab(results, "Файлы и папки")

        self.props_tree = QTreeWidget()
        self.props_tree.setHeaderLabels(["Свойство", "Значение"])
        self.props_tree.setRootIsDecorated(False)
        self.props_tree.setColumnWidth(0, 200)
        self.tabs.addTab(self.props_tree, "Свойства")
        box.addWidget(self.tabs, 1)
        self.search.textChanged.connect(self._filter)
        self.hits_only.toggled.connect(self._filter)

    def _selection_changed(self):
        items = self.tree.selectedItems()
        self.btn_analyze.setEnabled(len(items) == 1 and not items[0].isHidden()
                                    and not items[0].data(0, IS_DIR_ROLE))

    def _analyze_selection(self):
        items = self.tree.selectedItems()
        if len(items) == 1 and not items[0].isHidden() and not items[0].data(0, IS_DIR_ROLE):
            self.scan_file.emit(items[0].data(0, PATH_ROLE))

    def _filter_item(self, item):
        query = self.search.text().strip().casefold()
        hit = item.data(0, LEVEL_ROLE) in ("threat", "suspicious")
        hidden = (self.hits_only.isChecked() and not hit) or (
            bool(query) and not any(query in item.text(i).casefold() for i in (0, 4, 5)))
        if hidden and item.isSelected():
            item.setSelected(False)
        item.setHidden(hidden)

    def _filter(self):
        for item in self._items.values():
            self._filter_item(item)
        self._selection_changed()

    # ---------- загрузка папки ----------
    def set_folder(self, folder: str) -> None:
        self._cancel.set()
        self._cancel = cancel = threading.Event()
        self._request += 1
        request = self._request
        self._found: list[str] = []  # угрозы и подозрительные — для отчёта о работе
        self._found_extra: list[str] = []  # то же во вложенных папках (пишет поток проверки)
        self._big = 0  # вложенных папок тяжелее DIR_LIMIT
        self._walk_errors = 0
        self._failed = False
        self._started = time.monotonic()
        if self.folder != os.path.abspath(folder):
            self.search.clear()
            self.hits_only.setChecked(False)
        self.tabs.setCurrentIndex(0)
        self.banner.hide()
        self.count_label.setText("")
        self.folder = os.path.abspath(folder)
        self.tree.setSortingEnabled(False)
        self.tree.clear()
        self.props_tree.clear()
        self._items = {}
        files, dirs = [], []
        try:
            entries = sorted(os.scandir(self.folder), key=lambda e: e.name.lower())
        except OSError as e:
            self.tree.setSortingEnabled(True)
            self._done = self._total = 0
            self._on_finished(request, 0, 0, 0, f"Не удалось открыть папку: {e}")
            return
        for entry in entries:
            try:
                is_dir = entry.is_dir()
                st = entry.stat()
            except OSError:
                self._walk_errors += 1
                continue
            item = _Item([entry.name, "Папка" if is_dir else fileops.file_type(entry.path),
                          "считаю..." if is_dir else fileops.human_size(st.st_size),
                          fileops.fmt_time(st.st_mtime)[:16],
                          "Считаю размер..." if is_dir else "Ожидает проверки"])
            item.setData(0, PATH_ROLE, entry.path)
            item.setData(0, IS_DIR_ROLE, is_dir)
            item.setData(2, SORT_ROLE, -1 if is_dir else st.st_size)
            item.setData(3, SORT_ROLE, st.st_mtime)
            item.setToolTip(0, entry.path)
            item.setIcon(0, icon("folder" if is_dir else "file"))
            self.tree.addTopLevelItem(item)
            self._items[entry.path] = item
            if is_dir:
                if not entry.is_junction() and not entry.is_symlink():
                    dirs.append(entry.path)
                else:
                    item.setText(2, "")
                    item.setText(4, "Ссылка на другую папку, не проверяется")
            else:
                files.append(entry.path)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.count_label.setText(f"Объектов: {len(self._items)}")
        if self.search.text() or self.hits_only.isChecked():
            self._filter()
        self._done, self._total, self._dirs_pending = 0, len(files), len(dirs)
        self._update_progress()
        self.progress.show()
        self.props_tree.addTopLevelItem(QTreeWidgetItem(["Считаю...", ""]))
        sized: queue.Queue = queue.Queue()  # папки с посчитанным размером → проверка
        threading.Thread(target=self._sizes_job, args=(request, dirs, sized, cancel),
                         daemon=True).start()
        threading.Thread(target=self._scan_job, args=(request, files, sized, cancel),
                         daemon=True).start()
        threading.Thread(target=self._props_job, args=(request, self.folder, cancel),
                         daemon=True).start()

    def _sizes_job(self, request: int, dirs: list[str], sized: queue.Queue,
                   cancel: threading.Event) -> None:
        """Размер каждой вложенной папки; папка до DIR_LIMIT уходит на проверку со списком
        файлов. В конце — None: папок больше не будет."""
        for folder in dirs:
            if cancel.is_set():
                break
            files, size, count, opened = fileops.folder_files(folder, DIR_LIMIT, cancel,
                                                                stop_over=True)
            if cancel.is_set():
                break
            self.bridge.dir_size.emit(request, folder, size, count, opened)
            if files:
                sized.put((folder, files, opened))
        sized.put(None)

    def _scan_job(self, request: int, files: list[str], sized: queue.Queue,
                  cancel: threading.Event) -> None:
        threats = suspicious = 0
        try:
            signatures, rules, whitelist = rules_and_bases()
        except Exception as e:
            self.bridge.finished.emit(request, 0, 0, 0, f"Базы не загружены: {e}")
            return

        # проверка идёт в рабочих процессах (scanner.pool): интерфейс не делит с ней GIL;
        # повторная проверка неизменённых файлов берёт ответ из кэша вердиктов
        batch, sent = [], time.monotonic()
        errors = len(files)
        for path, reason, error in scan_pool.check_files(files, signatures, rules, whitelist,
                                                         cancel=cancel):
            if error is not None:
                level, text = "error", f"Не прочитан: {error.strerror or error}"
            else:
                level, text = classify(reason)
                errors -= 1
            threats += level == "threat"
            suspicious += level == "suspicious"
            batch.append((path, level, text))
            if time.monotonic() - sent >= BATCH_SECONDS:
                self.bridge.checked.emit(request, batch)
                batch, sent = [], time.monotonic()
        if batch:
            self.bridge.checked.emit(request, batch)
        while not cancel.is_set():
            entry = sized.get()
            if entry is None:
                break
            folder, folder_files, opened = entry
            t, s, failed = self._scan_dir(request, folder, folder_files, signatures, rules,
                                          whitelist, cancel, opened)
            threats += t
            suspicious += s
            errors += failed
        if not cancel.is_set():
            self.bridge.finished.emit(request, threats, suspicious, errors, "")

    def _scan_dir(self, request, folder, files, signatures, rules, whitelist,
                  cancel, opened=True) -> tuple[int, int, int]:
        """Проверка вложенной папки целиком; в строке папки — ход и итог."""
        threats = suspicious = done = 0
        found: list[str] = []
        sent = 0.0
        total = len(files)
        errors = total
        unsent = 0  # проверено с прошлого сигнала шкале
        for path, reason, error in scan_pool.check_files(files, signatures, rules, whitelist,
                                                         cancel=cancel):
            done += 1
            unsent += 1
            if error is None:
                errors -= 1
                level, text = classify(reason)
                if level in ("threat", "suspicious"):
                    threats += level == "threat"
                    suspicious += level == "suspicious"
                    found.append(f"{path}: {text}")
            if time.monotonic() - sent >= BATCH_SECONDS:
                sent = time.monotonic()
                self.bridge.dir_state.emit(request, folder, "", f"Проверяю: {done} из {total}",
                                           "")
                self.bridge.advanced.emit(request, unsent)
                unsent = 0
        if unsent:
            self.bridge.advanced.emit(request, unsent)
        if cancel.is_set():
            return threats, suspicious, errors
        tip = "\n".join(found[:30]) + (f"\n...и ещё {len(found) - 30}" if len(found) > 30
                                        else "")
        if threats or suspicious or errors or not opened:
            level = "threat" if threats else "suspicious" if suspicious else "error"
            text = f"Проверено: {total - errors} из {total}"
            if threats or suspicious:
                text += f", угроз: {threats}, подозрительных: {suspicious}"
            if errors:
                text += f", ошибок: {errors}"
            if not opened:
                text += ", часть папки недоступна"
        else:
            level, text = "clean", f"Чисто (файлов: {total})"
        self.bridge.dir_state.emit(request, folder, level, text, tip)
        if request == self._request:
            self._found_extra.extend(found)
        return threats, suspicious, errors

    def _props_job(self, request: int, folder: str, cancel: threading.Event) -> None:
        try:
            rows = fileops.folder_properties(folder, cancel)
        except OSError as e:
            rows = [("Ошибка", str(e))]
        if not cancel.is_set():
            self.bridge.props.emit(request, rows)

    def _paint(self, item, level: str) -> None:
        item.setData(0, LEVEL_ROLE, level)
        if level in COLORS:
            item.setForeground(4, QColor(COLORS[level]))
        if self.search.text() or self.hits_only.isChecked():
            self._filter_item(item)

    def _update_progress(self) -> None:
        bar = self.progress
        if self._total == 0 and self._dirs_pending:
            bar.setRange(0, 0)  # файлов пока нет, считается размер папок — «бегущая» шкала
            bar.setFormat("Считаю размер вложенных папок...")
            return
        bar.setRange(0, max(1, self._total))
        bar.setValue(min(self._done, self._total))
        tail = f" (считаю папки: {self._dirs_pending})" if self._dirs_pending else ""
        bar.setFormat(f"Обработано {self._done} из {self._total} файлов — %p%{tail}")

    def _on_advanced(self, request: int, count: int) -> None:
        if request == self._request:
            self._done += count
            self._update_progress()

    def _on_dir_size(self, request: int, folder: str, size: int, count: int,
                     opened: bool) -> None:
        item = self._items.get(folder)
        if request != self._request or item is None or self._failed:
            return
        self._dirs_pending = max(0, self._dirs_pending - 1)
        if 0 < count and size <= DIR_LIMIT:
            self._total += count  # её файлы пойдут на проверку
        self._update_progress()
        if not opened:
            self._walk_errors += 1
            item.setText(2, "")
            item.setText(4, "Нет доступа")
            return
        item.setData(2, SORT_ROLE, size)
        if size > DIR_LIMIT:  # подсчёт остановлен на пороге: точный размер неизвестен
            self._big += 1
            item.setText(2, f"> {LIMIT_TEXT}")
            item.setToolTip(2, f"Больше {LIMIT_TEXT}: дальше не считалось")
            text = f"Вес > {LIMIT_TEXT}, не проверена"
            item.setText(4, text)
            item.setToolTip(4, text)
            return
        item.setText(2, fileops.human_size(size))
        item.setToolTip(2, f"{fileops.exact_size(size)}, файлов: {count}")
        if count == 0:
            text = "Пустая"
        else:
            text = "Ожидает проверки"
        item.setText(4, text)
        item.setToolTip(4, text)

    def _on_dir_state(self, request: int, folder: str, level: str, text: str,
                      tip: str) -> None:
        item = self._items.get(folder)
        if request != self._request or item is None:
            return
        item.setText(4, text)
        item.setToolTip(4, tip or text)
        item.setText(5, tip.splitlines()[0] if tip else "")
        item.setToolTip(5, tip)
        self._paint(item, level)

    def _on_checked(self, request: int, batch) -> None:
        if request != self._request:
            return
        self._done += len(batch)
        self._update_progress()
        for path, level, text in batch:
            item = self._items.get(path)
            if item is None:
                continue
            result, _, detail = text.partition(": ")
            item.setText(4, result if detail else text)
            item.setText(5, detail)
            item.setToolTip(4, text)
            item.setToolTip(5, detail)
            if level in ("threat", "suspicious"):
                self._found.append(f"{path}: {text}")
            self._paint(item, level)

    def _on_finished(self, request: int, threats: int, suspicious: int, errors: int,
                     failure: str) -> None:
        if request != self._request:
            return
        self.progress.hide()
        self.banner.show()
        self._failed = bool(failure)
        if failure:
            for item in self._items.values():
                item.setText(4, "Не проверено")
                item.setToolTip(4, failure)
                item.setText(5, failure)
                self._paint(item, "error")
        incomplete = bool(failure or errors or self._walk_errors or self._big)
        if threats:
            state, text = "bad", f"Найдено угроз: {threats}, подозрительных: {suspicious}"
        elif suspicious:
            state, text = "warn", f"Подозрительных файлов: {suspicious}"
        elif incomplete:
            state, text = "warn", ""
        else:
            state, text = "good", "Угроз не найдено"
        if incomplete:
            text = (text + ". " if text else "") + "Проверка неполная"
            if failure:
                text += f". {failure}"
            else:
                text += f". Проверено файлов: {self._total - errors} из {self._total}"
                if errors:
                    text += f", ошибок файлов: {errors}"
                if self._walk_errors:
                    text += f", недоступных объектов или папок: {self._walk_errors}"
                if self._big:
                    text += f". Пропущено папок тяжелее {LIMIT_TEXT}: {self._big}"
        duration = time.monotonic() - self._started
        title = "Проверка папки не завершена" if incomplete else "Проверка папки завершена"
        self.banner.set_state(title, f"{text}. Обработано: {self._done} за {duration:.1f} с.",
                              state, "check" if state == "good" else "warning")
        if self.search.text() or self.hits_only.isChecked():
            self._filter()
        from recovery import activity
        activity.record("scan_folder", f"{self.folder}: {text}",
                        found=self._found + self._found_extra)
        self.summary.setToolTip(failure or "Ядра для проверки: " + scan_pool.get_pool().cores_text())
        self.status.emit(f"Проверка папки завершена. {text}", 10000)
        if incomplete:
            from diag import features
            features.end_if_active("scan.folder", False, error=text)
        else:
            self.scan_done.emit()

    def _on_props(self, request: int, rows) -> None:
        if request != self._request:
            return
        self.props_tree.clear()
        for key, value in rows:
            item = QTreeWidgetItem([key, value])
            item.setToolTip(1, value)
            self.props_tree.addTopLevelItem(item)

    # ---------- действия ----------
    def _selected(self) -> list[tuple[str, bool]]:
        return [(it.data(0, PATH_ROLE), bool(it.data(0, IS_DIR_ROLE)))
                for it in self.tree.selectedItems() if not it.isHidden()]

    def _double_clicked(self, item, _column) -> None:
        path = item.data(0, PATH_ROLE)
        if item.data(0, IS_DIR_ROLE):
            self.scan_folder.emit(path)
        else:
            self.scan_file.emit(path)

    def _menu(self, pos) -> None:
        selected = self._selected()
        if not selected:
            return
        paths = [p for p, _ in selected]
        first, first_is_dir = selected[0]
        files = [p for p, is_dir in selected if not is_dir]
        menu = QMenu(self)

        def add(text, handler, enabled=True):
            action = menu.addAction(text)
            action.setEnabled(enabled)
            action.triggered.connect(lambda checked=False: handler())

        single = len(selected) == 1
        if all(not is_dir for _, is_dir in selected):
            add("Открыть", lambda: self._safe(fileops.open_file, first), single)
            add("Открыть от имени администратора", lambda: self._open_admin(first), single)
            add("Открыть в проводнике", lambda: fileops.show_in_explorer(first), single)
            menu.addSeparator()
            add("Сканировать", lambda: self.scan_file.emit(first), single)
            add("Поместить в карантин", lambda: self._quarantine(files))
            add("Поместить в белый список", lambda: self._whitelist(files))
            menu.addSeparator()
            add("Копировать", lambda: self._copy(paths))
            add("Удалить", lambda: self._delete(paths))
            add("Переименовать", lambda: self._rename(first), single)
            menu.addSeparator()
            add("Свойства", lambda: self._properties(first, False), single)
        elif all(is_dir for _, is_dir in selected):
            add("Открыть в проводнике", lambda: fileops.open_folder(first), single)
            add("Сканировать", lambda: self.scan_folder.emit(first), single)
            menu.addSeparator()
            add("Удалить", lambda: self._delete(paths))
            add("Переименовать", lambda: self._rename(first), single)
            menu.addSeparator()
            add("Свойства", lambda: self._properties(first, True), single)
        else:  # выделены и файлы, и папки
            add("Копировать", lambda: self._copy(paths))
            add("Удалить", lambda: self._delete(paths))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _safe(self, fn, *args) -> None:
        try:
            fn(*args)
        except OSError as e:
            QMessageBox.warning(self, "Открыть", f"Не удалось открыть: {e}")

    def _open_admin(self, path: str) -> None:
        if not fileops.open_as_admin(path):
            self.status.emit("Запуск от имени администратора отменён или не удался", 6000)

    def _copy(self, paths: list[str]) -> None:
        data = QMimeData()
        data.setUrls([QUrl.fromLocalFile(p) for p in paths])  # вставляется в Проводнике
        data.setText("\n".join(paths))
        QApplication.clipboard().setMimeData(data)
        self.status.emit(f"Скопировано в буфер обмена: {len(paths)}. Вставьте в Проводнике "
                         "(Ctrl+V)", 6000)

    def _names(self, paths: list[str]) -> str:
        text = "\n".join(f"• {os.path.basename(p)}" for p in paths[:10])
        return text + (f"\n...и ещё {len(paths) - 10}" if len(paths) > 10 else "")

    def _delete(self, paths: list[str]) -> None:
        answer = QMessageBox.question(
            self, "Удалить", f"Переместить в Корзину ({len(paths)})?\n\n{self._names(paths)}\n\n"
            "Вернуть можно из Корзины Windows.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            fileops.to_recycle_bin(paths)
        except OSError as e:
            QMessageBox.warning(self, "Удалить", str(e))
        self.set_folder(self.folder)

    def _rename(self, path: str) -> None:
        old = os.path.basename(path)
        new, ok = QInputDialog.getText(self, "Переименовать", "Новое имя:", text=old)
        if not ok or not new.strip() or new.strip() == old:
            return
        try:
            fileops.rename(path, new.strip())
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "Переименовать", f"Не удалось: {e}")
            return
        self.journal_changed.emit()
        self.status.emit("Переименовано. Отменить можно в журнале действий.", 6000)
        self.set_folder(self.folder)

    def _quarantine(self, files: list[str]) -> None:
        answer = QMessageBox.question(
            self, "Карантин", f"Переместить в карантин ({len(files)})?\n\n{self._names(files)}\n\n"
            "Вернуть можно в «Журнале действий», вкладка «Карантин».")
        if answer != QMessageBox.StandardButton.Yes:
            return
        errors = []
        for path in files:
            try:
                fileops.quarantine(path, "Сканирование папки: перемещено пользователем")
            except NeedAdmin as e:
                errors.append(f"{os.path.basename(path)}: {e}")
            except PermissionError:
                errors.append(f"{os.path.basename(path)}: файл занят (программа запущена)")
            except OSError as e:
                errors.append(f"{os.path.basename(path)}: {e}")
        if errors:
            QMessageBox.warning(self, "Карантин", "Не удалось:\n" + "\n".join(errors[:10]))
        self.quarantine_changed.emit()
        self.journal_changed.emit()
        self.set_folder(self.folder)

    def _whitelist(self, files: list[str]) -> None:
        answer = QMessageBox.question(
            self, "Белый список",
            f"Доверять файлам ({len(files)})?\n\n{self._names(files)}\n\nОни перестанут "
            "проверяться, пока их содержимое не изменится. Отменить можно в журнале действий.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        added = 0
        for path in files:
            try:
                added += fileops.whitelist_file(path)
            except OSError as e:
                QMessageBox.warning(self, "Белый список", f"{os.path.basename(path)}: {e}")
        self.status.emit(f"Добавлено в белый список: {added}", 6000)
        self.quarantine_changed.emit()  # страница «Белый список» обновится вместе с карантином
        self.journal_changed.emit()
        self.set_folder(self.folder)

    def _properties(self, path: str, is_dir: bool) -> None:
        self.status.emit("Собираю свойства...", 3000)

        def job():
            try:
                rows = (fileops.folder_properties(path) if is_dir
                        else fileops.file_properties(path))
            except OSError as e:
                rows = [("Ошибка", str(e))]
            self.bridge.item_props.emit(f"Свойства: {os.path.basename(path)}", rows)

        threading.Thread(target=job, daemon=True).start()

    def stop(self) -> None:
        self._cancel.set()
