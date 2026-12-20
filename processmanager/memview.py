"""Окна «Память процесса» (регионы и модули) и «Поиск внедрения кода» по всем процессам."""
import os
import threading
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QHBoxLayout, QLabel, QMenu, QPlainTextEdit, QPushButton,
    QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from analyzer.code import hexdump
from processmanager import memdeep
from processmanager.colors import text_color
from processmanager.system import open_in_explorer
from ui import cards
from ui.widgets import SortItem, TaskProgress, make_tree

LEVEL_COLORS = {"suspicious": (255, 160, 110), "check": (255, 235, 150)}
LEVEL_TEXT = {"suspicious": "Подозрительно", "check": "На проверку", "normal": ""}
NUM_ROLE = Qt.ItemDataRole.UserRole + 1
REPORT_ROLE = Qt.ItemDataRole.UserRole + 3
FILTERS = ["Подозрительные и на проверку", "Все исполняемые", "Все регионы"]

_windows: list = []  # открытые окна без владельца: живут, пока не закрыты
_memory_windows: dict = {}
_injection_window = None


def keep_window(window) -> None:
    """Окно без родителя (не держится поверх окна, из которого открыто): хранить ссылку,
    пока его не закроют."""
    window.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    from ui import settings
    window.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, bool(settings.get("general/on_top")))
    _windows.append(window)
    def forget(*_):
        if window in _windows:
            _windows.remove(window)

    window.destroyed.connect(forget)


def show_memory(pid, name, created=None):
    from ui import access
    key = (pid, created)
    window = _memory_windows.get(key)
    if not access.retained(window, "btnMemoryDeep") and not access.allowed("btnMemoryDeep") and \
            not access.request("btnMemoryDeep", QApplication.activeWindow()):
        return None
    if window is None:
        window = MemoryDialog(pid, name, created=created)
        _memory_windows[key] = window
        keep_window(window)
        window.destroyed.connect(lambda *_: _memory_windows.pop(key, None))
    window.show()
    access.opened(window, "btnMemoryDeep")
    window.raise_()
    window.activateWindow()
    return window


def show_injections(analyze=None):
    global _injection_window
    from ui import access
    if not access.retained(_injection_window, "btnMemoryDeep") and not access.allowed("btnMemoryDeep") and \
            not access.request("btnMemoryDeep", QApplication.activeWindow()):
        return None
    if _injection_window is None:
        _injection_window = InjectionScanDialog(analyze=analyze)
        keep_window(_injection_window)
        def forget(*_):
            global _injection_window
            _injection_window = None
        _injection_window.destroyed.connect(forget)
    _injection_window.show()
    access.opened(_injection_window, "btnMemoryDeep")
    _injection_window.raise_()
    _injection_window.activateWindow()
    return _injection_window


def all_processes() -> list[tuple[int, str, str]]:
    """(PID, имя, файл) всех процессов, кроме ядра и самой программы — одним снимком
    (диспетчер процессов при открытии ещё может не успеть заполнить свой список)."""
    from processmanager import ntsnap
    me = os.getpid()
    procs = []
    for raw in ntsnap.list_processes():
        if raw.pid in (0, 4, me):
            continue
        procs.append((raw.pid, raw.name, ntsnap._exe_by_kernel(raw.pid)))
    return procs


class _Item(SortItem):
    """Строка с числовой сортировкой по колонкам, где задано NUM_ROLE."""
    SORT_ROLE = NUM_ROLE


def _tree(columns: list[str], widths: list[int]) -> QTreeWidget:
    tree = make_tree(columns, widths)
    tree.setSortingEnabled(True)
    tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    tree.customContextMenuRequested.connect(lambda pos, t=tree: _copy_menu(t, pos))
    return tree


def _copy_menu(tree: QTreeWidget, pos) -> None:
    items = tree.selectedItems()
    if not items:
        return
    menu = QMenu(tree)
    action = menu.addAction("Копировать строки")
    if menu.exec(tree.viewport().mapToGlobal(pos)) == action:
        QApplication.clipboard().setText("\n".join(
            "\t".join(it.text(c) for c in range(tree.columnCount())) for it in items))


def _paint(item: QTreeWidgetItem, level: str, columns: int) -> None:
    rgb = LEVEL_COLORS.get(level)
    if rgb:
        for col in range(columns):
            item.setBackground(col, QBrush(QColor(*rgb)))
            item.setForeground(col, QBrush(text_color(rgb)))


def _text_dialog(parent, title: str, text: str, folder: str = "") -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.resize(820, 560)
    box = QVBoxLayout(dialog)
    edit = QPlainTextEdit(text)
    edit.setReadOnly(True)
    edit.setFont(QFont("Consolas"))
    box.addWidget(edit, 1)
    row = QHBoxLayout()
    copy = QPushButton("Копировать")
    copy.clicked.connect(lambda: QApplication.clipboard().setText(text))
    row.addWidget(copy)
    if folder:
        show = QPushButton("Показать в папке")
        show.clicked.connect(lambda: open_in_explorer(folder))
        row.addWidget(show)
    row.addStretch()
    close = QPushButton("Закрыть")
    close.clicked.connect(dialog.accept)
    row.addWidget(close)
    box.addLayout(row)
    dialog.show()


def _size(n: int) -> str:
    return f"{n // 1024:,} КБ".replace(",", " ") if n >= 1024 else f"{n} Б"


class _Bridge(QObject):
    report = Signal(object)
    modules = Signal(object)
    batch = Signal(str)
    progress = Signal(int, int, object)  # сделано, всего, отчёт
    finished = Signal()
    message = Signal(str)


class MemoryDialog(QDialog):
    """Карта памяти одного процесса и его модули."""
    def __init__(self, pid: int, name: str, parent=None, *, created=None):
        super().__init__(parent)
        self.created = created
        self.setWindowTitle(f"Память процесса: {name} (PID {pid})")
        self.resize(1250, 700)
        self.setWindowFlag(Qt.WindowType.WindowMaximizeButtonHint, True)
        self.pid, self.name = pid, name
        self.report: memdeep.MemoryReport | None = None
        self._reader = None
        self.bridge = _Bridge()
        self.bridge.report.connect(self._on_report)
        self.bridge.modules.connect(self._on_modules)

        layout = QVBoxLayout(self)
        hint = QLabel(
            "Признаки внедрения кода: приватная исполняемая память, участки RWX (чтение, запись "
            "и выполнение), заголовок PE в приватной памяти, образ вне списка модулей. У "
            "браузеров, .NET и Java исполняемая приватная память нормальна: так работает JIT.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.summary = QLabel("Читаю память процесса...")
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.progress = TaskProgress("Проверка памяти и подписей модулей")
        layout.addWidget(self.progress)
        self.bridge.message.connect(self.summary.setText)
        self.bridge.finished.connect(self._read_finished)

        tabs = QTabWidget()
        regions = QWidget()
        box = QVBoxLayout(regions)
        row = QHBoxLayout()
        self.filter = QComboBox()
        self.filter.addItems(FILTERS)
        self.filter.currentIndexChanged.connect(lambda _: self._fill_regions())
        self.refresh = QPushButton("Обновить")
        self.refresh.clicked.connect(self.start)
        row.addWidget(QLabel("Показать:"))
        row.addWidget(self.filter)
        row.addStretch()
        row.addWidget(self.refresh)
        box.addLayout(row)
        self.regions_tree = _tree(
            ["Адрес", "Размер", "Права", "Тип", "Состояние", "Оценка", "Причина", "Файл"],
            [150, 90, 80, 140, 120, 120, 380, 300])
        self.regions_tree.itemDoubleClicked.connect(self._open_region)
        box.addWidget(self.regions_tree, 1)
        box.addWidget(QLabel("Двойной щелчок: первые 4 КБ в hex с правами вашего GUI. "
                            "Сырые данные защищённых чужих процессов ядро не экспортирует."))
        tabs.addTab(regions, "Регионы памяти")

        modules = QWidget()
        box = QVBoxLayout(modules)
        self.modules_tree = _tree(["Модуль", "Базовый адрес", "Размер", "Подпись", "Оценка",
                                   "Путь"], [220, 150, 90, 260, 260, 400])
        self.modules_tree.itemDoubleClicked.connect(self._open_module)
        box.addWidget(self.modules_tree, 1)
        box.addWidget(QLabel("Двойной щелчок по модулю: сведения о файле и переход к нему."))
        tabs.addTab(modules, "Модули")
        layout.addWidget(tabs, 1)
        self.start()

    def _open_region(self, item, _column) -> None:
        base, size = item.data(0, NUM_ROLE), item.data(1, NUM_ROLE)
        if base is None or self.report is None:
            return
        region = next((r for r in self.report.regions if r.base == base), None)
        data, error = memdeep.read_region(self.pid, base, min(size or 0, 4096))
        lines = [f"Адрес: {base:016X}", f"Размер: {_size(size)}",
                 f"Права: {item.text(2)}, тип: {item.text(3)}, состояние: {item.text(4)}"]
        if region is not None:
            lines.append(f"Права при выделении: {memdeep.protect_text(region.allocation_protect)}, "
                         f"начало выделения: {region.allocation_base:016X}")
        if item.text(6):
            lines.append(f"Причина: {item.text(6)}")
        if item.text(7):
            lines.append(f"Файл: {item.text(7)}")
        if data[:2] == b"MZ":
            lines.append("В начале региона заголовок PE (MZ): здесь лежит программа или библиотека")
        lines.append("")
        lines.append(hexdump(data, base) if data else error)
        _text_dialog(self, f"Регион {base:016X}", "\n".join(lines))

    def _open_module(self, item, _column) -> None:
        path = item.text(5)
        module = next((m for m in self.report.modules if m.path == path), None) if self.report else None
        if module is None:
            return
        lines = [f"Модуль: {os.path.basename(path)}", f"Путь: {path}",
                 f"Базовый адрес: {module.base:016X}", f"Размер в памяти: {_size(module.size)}",
                 f"Подпись: {module.sig or 'проверяется...'}",
                 f"Оценка: {'; '.join(module.reasons) or 'замечаний нет'}"]
        try:
            st = os.stat(path)
            lines.append(f"Размер файла: {_size(st.st_size)}")
        except OSError:
            lines.append("Файл на диске не найден")
        _text_dialog(self, os.path.basename(path), "\n".join(lines),
                     folder=path if os.path.exists(path) else "")

    def _read_finished(self):
        self.progress.finish()
        self.refresh.setEnabled(True)

    def start(self) -> None:
        if not self.refresh.isEnabled():
            return
        self.refresh.setEnabled(False)
        self.summary.setText("Читаю память процесса...")
        self.progress.start()
        self._reader = threading.Thread(target=self._job, daemon=True)
        self._reader.start()

    def _job(self) -> None:
        from service import toolviews
        try:
            report = toolviews.memory_report(self.pid, self.name, self.created)
            self.bridge.report.emit(report)
            if report.modules:
                memdeep.assess_modules(report.modules)
                self.bridge.modules.emit(report)
        except Exception as error:
            self.bridge.message.emit(f"Не удалось завершить проверку памяти. {error}")
        finally:
            self.bridge.finished.emit()

    def _on_report(self, report) -> None:
        self.report = report
        self.summary.setText(report.summary() + (" (32-разрядный процесс)" if report.wow64 else ""))
        self._fill_regions()
        self._fill_modules(checking=bool(report.modules))
        if report.modules:
            self.summary.setText(self.summary.text() + " Проверяю подписи модулей…")

    def _on_modules(self, report) -> None:
        if report is self.report:
            self.summary.setText(report.summary() + (" (32-разрядный процесс)" if report.wow64 else ""))
            self._fill_modules(checking=False)

    def _fill_regions(self) -> None:
        tree = self.regions_tree
        tree.setSortingEnabled(False)
        tree.clear()
        if self.report is None:
            return
        mode = self.filter.currentIndex()
        items = []
        for r in self.report.regions:
            if mode == 0 and r.level == "normal":
                continue
            if mode == 1 and not r.executable:
                continue
            item = _Item([f"{r.base:016X}", _size(r.size), memdeep.protect_text(r.protect),
                          memdeep.TYPE_TEXT.get(r.type, hex(r.type)),
                          memdeep.STATE_TEXT.get(r.state, hex(r.state)), LEVEL_TEXT[r.level],
                          "; ".join(r.reasons), r.mapped_file])
            item.setData(0, NUM_ROLE, r.base)
            item.setData(1, NUM_ROLE, r.size)
            item.setToolTip(6, "; ".join(r.reasons))
            item.setToolTip(7, r.mapped_file)
            _paint(item, r.level, 8)
            items.append(item)
        tree.addTopLevelItems(items)
        tree.setSortingEnabled(True)
        if mode == 0 and not items:
            tree.addTopLevelItem(QTreeWidgetItem(["Подозрительных регионов не найдено"]))

    def _fill_modules(self, checking: bool) -> None:
        tree = self.modules_tree
        tree.setSortingEnabled(False)
        tree.clear()
        items = []
        for m in self.report.modules:
            item = _Item([os.path.basename(m.path), f"{m.base:016X}", _size(m.size),
                          "проверяю..." if checking else m.sig,
                          "; ".join(m.reasons), m.path])
            item.setData(1, NUM_ROLE, m.base)
            item.setData(2, NUM_ROLE, m.size)
            item.setToolTip(5, m.path)
            if not checking:
                _paint(item, m.level, 6)
            items.append(item)
        tree.addTopLevelItems(items)
        tree.setSortingEnabled(True)
        if not checking:
            tree.sortItems(4, Qt.SortOrder.DescendingOrder)  # проблемные модули сверху


class InjectionScanDialog(QDialog):
    """Проверка карты памяти всех процессов: где есть признаки внедрения кода. Путь и
    подробности — в описании (двойной щелчок или правая кнопка), там же действия."""
    def __init__(self, procs: list[tuple[int, str, str]] | None = None, parent=None,
                 analyze=None):
        super().__init__(parent)
        self.analyze = analyze  # открыть файл в сканере (главное окно)
        self.setWindowTitle("Поиск внедрения кода в процессах")
        self.resize(1100, 640)
        self.setWindowFlag(Qt.WindowType.WindowMaximizeButtonHint, True)
        self.procs = procs or []
        self._cancel = threading.Event()
        self.bridge = _Bridge()
        self.bridge.progress.connect(self._on_progress)
        self.bridge.finished.connect(self._on_finished)

        self._failure = ""
        self._batch_error = ""
        layout = cards.layout(self, "Память процессов")
        self.status = QLabel("Получаю список процессов…")
        self.bridge.message.connect(self.status.setText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.progress = TaskProgress("Поиск внедрения кода")
        layout.addWidget(self.progress)
        self.bridge.batch.connect(self._on_batch)
        self.progress.start()
        self.tree = _tree(["Процесс", "PID", "Подозрительных", "На проверку", "Приватных X",
                           "RWX", "Главная причина"],
                          [200, 70, 120, 100, 100, 70, 380])
        self.tree.itemDoubleClicked.connect(lambda item, col: self.describe(item))
        self.tree.customContextMenuRequested.connect(self._menu)
        layout.addWidget(self.tree, 1)
        row = QHBoxLayout()
        self.btn_stop = QPushButton("Остановить")
        self.btn_stop.clicked.connect(self._stop)
        row.addWidget(QLabel("Двойной щелчок или правая кнопка: описание процесса и "
                             "действия (карта памяти, завершить, сканер)."))
        row.addStretch()
        row.addWidget(self.btn_stop)
        layout.addLayout(row)
        self._done = 0
        self._found = 0
        threading.Thread(target=self._job, daemon=True).start()

    def _stop(self):
        self._cancel.set()
        self.btn_stop.setEnabled(False)
        self.status.setText("Останавливаю проверку…")

    def _on_batch(self, message: str):
        if not self._cancel.is_set():
            self.status.setText(message)
            self.progress.process_update(message)

    def _job(self) -> None:
        try:
            self._scan()
        except Exception as error:
            self._failure = f"Проверка прервана. {error}"
        finally:
            self.bridge.finished.emit()

    def _scan(self):
        from service import toolclient, toolviews
        if toolclient.available("process.memory_batch"):
            data = toolviews.process_batch(maps=True, cancel=self._cancel, say=self.bridge.batch.emit)
            for index, row in enumerate(data["items"], 1):
                report = toolviews.memory_from_data(row["result"])
                report.exe = row["exe"]
                report.created = row["created"]
                report.broker_counts = row.get("counts")
                self.bridge.progress.emit(index, data["total"], report)
            self._batch_error = (f"Частичная проверка: {len(data['items'])}/{data['total']}."
                                 if data["incomplete"] else "")
            errors = sum(bool(row["result"].get("error")) for row in data["items"])
            if errors:
                self._batch_error += f" Недоступно или с ошибкой: {errors} процессов."
            return
        if not self.procs:
            self.procs = all_processes()
        from processmanager import ntsnap
        births = {p.pid: p.created for p in ntsnap.list_processes()}

        def work(proc):
            if self._cancel.is_set():
                return None
            pid, name, exe = proc
            report = memdeep.inspect_process(pid, name)  # Без backend — только исходные права.
            report.exe = exe
            report.created = births.get(pid)
            return report

        with ThreadPoolExecutor(max_workers=4) as pool:
            for i, report in enumerate(pool.map(work, self.procs), 1):
                if report is None:
                    break
                self.bridge.progress.emit(i, len(self.procs), report)

    def _on_progress(self, done: int, total: int, report) -> None:
        self._done = done
        if not self._cancel.is_set() and (self.progress.maximum() == 0 or done >= self.progress.value()):
            self.progress.advance(done, total)
            self.status.setText(f"Проверено процессов: {done} из {total}. "
                                f"С признаками внедрения: {self._found}")
        if report is None or report.error:
            return
        suspicious = [r for r in report.regions if r.level == "suspicious"]
        check = [r for r in report.regions if r.level == "check"]
        if not suspicious and not check:
            return
        executable = [r for r in report.regions if r.executable]
        private_x = sum(1 for r in executable if r.type == memdeep.MEM_PRIVATE)
        rwx = sum(1 for r in executable if r.protect & memdeep.WRITE_EXEC)
        counts = getattr(report, "broker_counts", None) or {
            "suspicious": len(suspicious), "check": len(check), "private_x": private_x, "rwx": rwx}
        main = (suspicious or check)[0].reasons[0]
        item = _Item([report.name, str(report.pid), str(counts["suspicious"]), str(counts["check"]),
                      str(counts["private_x"]), str(counts["rwx"]), main])
        item.setData(0, REPORT_ROLE, report)
        item.setToolTip(0, getattr(report, "exe", "") or report.name)
        for col, value in ((1, report.pid), (2, counts["suspicious"]), (3, counts["check"]),
                           (4, counts["private_x"]), (5, counts["rwx"])):
            item.setData(col, NUM_ROLE, value)
        _paint(item, "suspicious" if suspicious else "check", 7)
        if suspicious:
            self._found += 1
        self.tree.addTopLevelItem(item)

    def _on_finished(self) -> None:
        self.progress.finish()
        self.btn_stop.setEnabled(False)
        self.tree.sortItems(2, Qt.SortOrder.DescendingOrder)
        prefix = "Остановлено" if self._cancel.is_set() else "Готово"
        if self._failure:
            self.status.setText(self._failure)
            return
        self.status.setText(
            f"{prefix}. Проверено процессов: {self._done}. С подозрительными регионами: {self._found}, всего в списке: "
            f"{self.tree.topLevelItemCount()}. Жёлтые строки чаще всего нормальны (JIT, "
             "переходники); оранжевые стоит открыть и проверить.")
        if self._batch_error:
            self.status.setText(self.status.text() + "\n" + self._batch_error)

    def _open(self, item, _column=0) -> None:
        pid = item.data(1, NUM_ROLE)
        if pid is not None:
            report = item.data(0, REPORT_ROLE)
            show_memory(pid, item.text(0), getattr(report, "created", None))

    def _menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        if item is None:
            return
        exe = getattr(item.data(0, REPORT_ROLE), "exe", "") or ""
        menu = QMenu(self)
        menu.addAction("Описание", lambda: self.describe(item))
        menu.addAction("Карта памяти и модули", lambda: self._open(item))
        menu.addSeparator()
        menu.addAction("Проверить файл в сканере",
                       lambda: self._analyze(exe)).setEnabled(bool(exe and self.analyze))
        menu.addAction("Показать в проводнике",
                       lambda: open_in_explorer(exe)).setEnabled(bool(exe))
        menu.addAction("Завершить процесс", lambda: self._kill(item))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _analyze(self, exe: str) -> None:
        if exe and self.analyze:
            self.analyze(exe)

    def _kill(self, item) -> None:
        from PySide6.QtWidgets import QMessageBox
        from processmanager import system
        from service import toolclient, toolviews
        pid, name = item.data(1, NUM_ROLE), item.text(0)
        report = item.data(0, REPORT_ROLE)
        created = getattr(report, "created", None)
        if created is None:
            QMessageBox.warning(self, "Завершить процесс", "Нет подтверждённого времени запуска: обновите проверку.")
            return
        answer = QMessageBox.question(self, "Завершить процесс",
                                      f"Завершить {name} (PID {pid})? Несохранённые данные "
                                      "этой программы пропадут.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        def terminate():
            try:
                current = next((p for p in system.take_snapshot() if p.pid == pid and p.created == created), None)
                if current is None:
                    raise ValueError("Процесс уже завершён или PID использован повторно")
                text = system.run_action("terminate", current)
                if text == system.NO_ACCESS and toolclient.available("process.terminate"):
                    text = toolviews.process_action("terminate", current)
            except (OSError, ValueError) as error:
                text = str(error)
            self.bridge.message.emit(text)
        threading.Thread(target=terminate, daemon=True).start()

    def describe(self, item) -> None:
        report = item.data(0, REPORT_ROLE)
        if report is None:
            return
        from ui.details import show_details
        exe = getattr(report, "exe", "") or ""
        regions = [r for r in report.regions if r.level in ("suspicious", "check")]
        reasons = []
        for r in regions[:12]:
            reasons.append(f"0x{r.base:X} ({LEVEL_TEXT.get(r.level, r.level)}): "
                           + "; ".join(r.reasons))
        rows = [("Процесс", report.name), ("PID", str(report.pid)), ("Файл", exe),
                ("Подозрительных регионов", item.text(2)), ("На проверку", item.text(3)),
                ("Приватных исполняемых", item.text(4)), ("RWX", item.text(5)),
                ("Главная причина", item.text(6))]
        rows += [(f"Регион {i}", text) for i, text in enumerate(reasons, 1)]
        if len(regions) > 12:
            rows.append(("…", f"ещё регионов: {len(regions) - 12} (в карте памяти)"))
        actions = [("Карта памяти и модули", lambda d: self._open(item)),
                   ("Завершить процесс", lambda d: self._kill(item))]
        if exe:
            actions.insert(1, ("Проверить файл в сканере", lambda d: self._analyze(exe)))
            actions.insert(2, ("Показать в проводнике", lambda d: open_in_explorer(exe)))
        show_details(self, f"Процесс {report.name}: описание", rows, actions)

    def closeEvent(self, event) -> None:
        self._cancel.set()
        super().closeEvent(event)
