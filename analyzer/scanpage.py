"""Страница «Сканирование папки/файла»: файл анализируется подробно, папка — списком
своих файлов и папок."""
import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLineEdit, QStackedWidget, QVBoxLayout,
    QWidget,
)

from analyzer.folderview import FolderView
from analyzer.window import FileView
from ui import cards


def _folder_done(*_):
    from diag import features
    features.end_if_active("scan.folder", True)



def documents_dir() -> str:
    """Папка «Документы» пользователя (с учётом переноса в OneDrive и т. п.)."""
    from PySide6.QtCore import QStandardPaths
    return QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)

class ScanPage(QWidget):
    status = Signal(str, int)
    quarantine_changed = Signal()
    journal_changed = Signal()
    folder_scanned = Signal()

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 12, 20, 16)
        layout.setSpacing(12)
        top = QWidget()
        head = cards.layout(top, "Сканирование папки/файла")
        head.setContentsMargins(0, 0, 0, 0)
        frame, controls, _ = cards.card("Объект проверки", "Вручную")
        row = QHBoxLayout()
        row.setSpacing(10)
        self.btn_up = cards.button("", "up")
        self.btn_up.setFixedWidth(36)
        self.btn_up.setToolTip("На уровень выше")
        self.btn_up.setAccessibleName("На уровень выше")
        self.btn_up.clicked.connect(self.go_up)
        self.path_edit = QLineEdit()
        self.path_edit.setAcceptDrops(False)
        self.path_edit.setClearButtonEnabled(True)
        self.path_edit.setPlaceholderText("Укажите путь или перетащите файл или папку сюда")
        self.path_edit.returnPressed.connect(self.scan_clicked)
        btn_file = cards.button("Файл…", "file")
        btn_file.clicked.connect(self.choose_file)
        btn_folder = cards.button("Папка…", "folder")
        btn_folder.clicked.connect(self.choose_folder)
        self.btn_scan = cards.button("Сканировать", primary=True)
        self.btn_scan.setMinimumWidth(138)
        self.btn_scan.clicked.connect(self.scan_clicked)
        for w in (self.btn_up, self.path_edit, btn_file, btn_folder, self.btn_scan):
            row.addWidget(w, 1 if w is self.path_edit else 0)
        controls.addLayout(row)
        controls.addWidget(cards.label("Файлы проверяются без запуска. Вложенные папки можно открыть отдельно.",
                                       "hint", True))
        head.addWidget(frame)
        layout.addWidget(top)
        self.stack = QStackedWidget()
        hint = self._start_view()
        for control in (self.btn_up, btn_file, btn_folder):
            control.hide()
            self.stack.currentChanged.connect(lambda index, w=control: w.setVisible(index != 0))
        self.file_view = FileView()
        self.folder_view = FolderView()
        for w in (hint, self.file_view, self.folder_view):
            self.stack.addWidget(w)
        layout.addWidget(self.stack, 1)

        for view in (self.file_view, self.folder_view):
            view.status.connect(self.status.emit)
            view.quarantine_changed.connect(self.quarantine_changed.emit)
        self.folder_view.journal_changed.connect(self.journal_changed.emit)
        self.folder_view.scan_file.connect(self.scan)
        self.folder_view.scan_folder.connect(self.scan)
        self.folder_view.scan_done.connect(self.folder_scanned.emit)
        self.folder_view.scan_done.connect(_folder_done)
        self.file_view.busy_changed.connect(lambda busy: self.btn_scan.setEnabled(not busy))
        self._current: str | None = None
        self.btn_up.setEnabled(False)

    def _start_view(self):
        start = QWidget()
        body = cards.layout(start)
        body.setContentsMargins(0, 0, 0, 0)
        choices = QHBoxLayout()
        choices.setSpacing(14)
        for title, picture, name, desc, text, slot in (
                ("Проверка файла", "file", "Подробный анализ одного файла",
                 "Посмотрите цифровую подпись, хэши, строки и структуру файла. Для программ доступна декомпиляция.",
                 "Выбрать файл…", self.choose_file),
                ("Проверка папки", "folder", "Результаты по каждому файлу",
                 "Проверьте содержимое папки одним действием. Для подробного анализа откройте нужную строку в списке.",
                 "Выбрать папку…", self.choose_folder)):
            frame, box, _ = cards.card(title)
            box.setSpacing(16)
            frame.setMinimumHeight(245)
            box.addWidget(cards.glyph(picture, 34))
            box.addWidget(cards.label(name, "cardTitle", True))
            box.addWidget(cards.label(desc, "desc", True))
            box.addStretch()
            button = cards.button(text, picture)
            button.setMinimumWidth(145)
            button.clicked.connect(slot)
            box.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
            choices.addWidget(frame, 1)
        body.addLayout(choices)
        drop = QFrame()
        drop.setProperty("drop", True)
        box = QVBoxLayout(drop)
        box.setSpacing(10)
        box.addStretch()
        for w in (cards.glyph("scan", 42), cards.label("Перетащите файл или папку в это окно", "number"),
                  cards.label("Проверка начнётся автоматически.", "hint")):
            box.addWidget(w, 0, Qt.AlignmentFlag.AlignCenter)
        box.addStretch()
        body.addWidget(drop, 1)
        return start

    # ---------- выбор ----------
    def choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Файл для проверки", self._start_dir())
        if path:
            self.scan(path)

    def choose_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Папка для проверки", self._start_dir())
        if path:
            self.scan(path)

    def _start_dir(self) -> str:
        """Папка, с которой открываются «Файл...» и «Папка...»: текущая проверенная, иначе
        «Документы» (раньше — рабочая папка, то есть папка самой программы)."""
        if self._current:
            return self._current if os.path.isdir(self._current) else os.path.dirname(self._current)
        return documents_dir()

    def scan_clicked(self) -> None:
        path = self.path_edit.text().strip().strip('"')
        if path:
            self.scan(path)

    def go_up(self) -> None:
        if self._current:
            parent = os.path.dirname(os.path.normpath(self._current))
            if parent and parent != self._current:
                self.scan(parent)

    def scan(self, path: str) -> None:
        """Файл: подробный анализ; папка: список и проверка её файлов."""
        path = os.path.normpath(os.path.expandvars(path))
        from diag import features
        if os.path.isdir(path):
            features.begin("scan.folder")
            self._current = path
            self.path_edit.setText(path)
            self.stack.setCurrentWidget(self.folder_view)
            self.folder_view.set_folder(path)
        elif os.path.isfile(path):
            features.begin("scan.file")
            if self.file_view.load_file(path):
                self._current = path
                self.path_edit.setText(path)
                self.stack.setCurrentWidget(self.file_view)
        else:
            self.status.emit(f"Не найдено: {path}", 6000)
            return
        parent = os.path.dirname(path)
        self.btn_up.setEnabled(bool(parent) and parent != path)

    # ---------- перетаскивание ----------
    def dragEnterEvent(self, event):
        if any(u.isLocalFile() for u in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event):
        for url in event.mimeData().urls():
            if url.isLocalFile():
                event.acceptProposedAction()
                self.scan(url.toLocalFile())
                break

    def shutdown(self) -> None:
        self.folder_view.stop()
