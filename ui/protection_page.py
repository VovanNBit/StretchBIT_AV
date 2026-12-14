"""Страница «Защита». Управление защитой и проверками остаётся в MainWindow."""
from PySide6.QtCore import QEvent, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QProgressBar, QPushButton, QSizePolicy, QStyle, QToolButton,
    QVBoxLayout, QWidget,
)
from shiboken6 import isValid

SCANNED_ROLE = Qt.ItemDataRole.UserRole + 102
MESSAGE_ROLE = Qt.ItemDataRole.UserRole + 103
STYLE = """
    QFrame[card="true"] { background: palette(base); border: 1px solid __BORDER__;
                          border-radius: 12px; }
    QFrame[card="true"] QLabel { background: transparent; border: none; }
    QLabel[role="pageTitle"] { font-size: 20pt; font-weight: 600; }
    QLabel[role="cardTitle"] { font-size: 11pt; font-weight: 600; }
    QLabel[role="hint"] { color: __MUTED__; }
    QLabel[role="badge"] { color: __MUTED__; padding: 3px 8px;
                          background: palette(alternate-base); border-radius: 6px; }
    QPushButton { padding: 7px 12px; border: 1px solid __BORDER__; border-radius: 7px;
                  background: palette(button); color: palette(button-text); }
    QPushButton:hover { border-color: palette(highlight); }
    QPushButton:focus, QLineEdit:focus { border: 1px solid palette(highlight); }
    QPushButton:disabled { color: palette(placeholder-text); }
    QPushButton[primary="true"] { background: palette(highlight);
        color: palette(highlighted-text); border-color: palette(highlight); font-weight: 600; }
    QLineEdit, QComboBox { padding: 7px 9px; border: 1px solid __BORDER__;
                          border-radius: 7px; background: palette(base); }
    QToolButton { border: none; background: transparent; color: palette(link);
                  padding: 4px 0; text-align: left; }
    QListWidget { background: palette(base); border: 1px solid __BORDER__; border-radius: 7px; }
    QListWidget::item { padding: 6px 9px; }
    QListWidget::item:selected { background: palette(highlight); color: palette(highlighted-text); }
    QProgressBar { border: none; border-radius: 3px; background: palette(alternate-base); }
    QProgressBar::chunk { background: palette(highlight); border-radius: 3px; }
"""


def _label(text="", role="", wrap=True):
    label = QLabel(text)
    label.setWordWrap(wrap)
    if wrap:
        label.setMinimumWidth(0)
        policy = label.sizePolicy()
        policy.setHorizontalPolicy(QSizePolicy.Policy.Ignored)
        policy.setHeightForWidth(True)
        label.setSizePolicy(policy)
    if role:
        label.setProperty("role", role)
    return label


def _card(title):
    card = QFrame()
    card.setProperty("card", True)
    layout = QVBoxLayout(card)
    layout.setContentsMargins(16, 12, 16, 12)
    layout.setSpacing(8)
    heading = QHBoxLayout()
    heading.addWidget(_label(title, "cardTitle", wrap=False))
    heading.addStretch()
    layout.addLayout(heading)
    return card, layout, heading


class ProtectionLog(QListWidget):
    """Фильтр отображения. Строки не удаляются, контекстное меню и пути сохраняются."""
    counts_changed = Signal(int, int)

    def __init__(self):
        super().__init__()
        self._query, self._show_ok, self._visible = "", True, 0
        self.setUniformItemSizes(True)
        self.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.model().rowsInserted.connect(self._inserted)
        self.model().rowsAboutToBeRemoved.connect(self._removing)
        self.model().rowsRemoved.connect(lambda *args: self._counts())
        self.model().modelReset.connect(self._reset)

    def _matches(self, item):
        if not self._show_ok and item.data(SCANNED_ROLE):
            return False
        return not self._query or self._query in (
            item.data(MESSAGE_ROLE) or item.text()).casefold()

    def set_filter(self, query="", show_ok=True):
        self._query, self._show_ok = query.strip().casefold(), show_ok
        self._visible = 0
        for index in range(self.count()):
            item = self.item(index)
            visible = self._matches(item)
            item.setHidden(not visible)
            if not visible:
                item.setSelected(False)
            self._visible += visible
        self._counts()

    def _inserted(self, parent, first, last):
        for index in range(first, last + 1):
            item = self.item(index)
            detail = item.toolTip()
            message = item.text()
            if detail and not detail.startswith("Правый клик:"):
                message += "\n" + detail
            item.setData(MESSAGE_ROLE, message)
            if not detail or detail.startswith("Правый клик:"):
                item.setToolTip(item.text() + ("\n\n" + detail if detail else ""))
            visible = self._matches(item)
            item.setHidden(not visible)
            self._visible += visible
        self._counts()

    def _removing(self, parent, first, last):
        # QListWidget уже сбрасывает hidden-флаг удаляемой строки до этого сигнала.
        self._visible -= sum(self._matches(self.item(i)) for i in range(first, last + 1))

    def _reset(self):
        self._visible = 0
        if isValid(self):
            self._counts()

    def _counts(self):
        self.counts_changed.emit(self._visible, self.count())


class ProtectionPage(QWidget):
    open_journal = Signal()

    def __init__(self):
        super().__init__()
        self._ready, self._running = False, False
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 12, 20, 16)
        root.setSpacing(12)
        root.addWidget(_label("Защита", "pageTitle", wrap=False))

        # Статус не обещает отсутствие угроз: это именно состояние мониторинга.
        self.hero = QFrame()
        self.hero.setObjectName("protectionHero")
        hero = QHBoxLayout(self.hero)
        hero.setContentsMargins(18, 12, 18, 12)
        hero.setSpacing(16)
        self.hero_icon = QLabel()
        self.hero_icon.setFixedSize(44, 44)
        texts = QVBoxLayout()
        texts.setSpacing(4)
        self.hero_title = QLabel()
        self.protect_status = _label("Новые и изменённые файлы сейчас не проверяются.", "hint")
        texts.addWidget(self.hero_title)
        texts.addWidget(self.protect_status)
        self.protect_btn = QPushButton("Включить защиту")
        self.protect_btn.setMinimumSize(QSize(170, 38))
        hero.addWidget(self.hero_icon)
        hero.addLayout(texts, 1)
        hero.addWidget(self.protect_btn)
        root.addWidget(self.hero)

        self.grid = QGridLayout()
        self.grid.setSpacing(14)
        self.folders_card, layout, heading = _card("Папки под наблюдением")
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.folder_count = _label("0 папок", "badge", wrap=False)
        heading.addWidget(self.folder_count)
        layout.addWidget(_label(
            "Новые и изменённые файлы в этих папках проверяются автоматически.", "hint"))
        self.watch_list = QListWidget()
        self.watch_list.setMinimumHeight(64)
        self.watch_list.setMaximumHeight(84)
        self.watch_list.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.watch_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.watch_list.model().rowsInserted.connect(self._folders_changed)
        self.watch_list.model().rowsRemoved.connect(self._folders_changed)
        self.watch_list.model().modelReset.connect(self._folders_changed)
        layout.addWidget(self.watch_list)
        row = QHBoxLayout()
        self.watch_add_btn = QPushButton("Добавить папку…")
        self.watch_add_btn.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DirOpenIcon))
        self.watch_remove_btn = QPushButton("Убрать выбранную")
        row.addWidget(self.watch_add_btn)
        row.addWidget(self.watch_remove_btn)
        row.addStretch()
        layout.addLayout(row)
        layout.addStretch()
        self.grid.addWidget(self.folders_card, 0, 0)

        # Длинное описание доступно по запросу, а не растягивает основную карточку.
        self.scan_card, layout, heading = _card("Проверка компьютера")
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        heading.addWidget(_label("Вручную", "badge", wrap=False))
        layout.addWidget(_label("Выберите диск и глубину проверки. Результаты откроются "
                                "в отдельном окне.", "hint"))
        self.full_drive = QComboBox()
        self.full_drive.setAccessibleName("Диск для проверки")
        self.full_drive.currentTextChanged.connect(self.full_drive.setToolTip)
        self.full_drive.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.full_drive.setMinimumContentsLength(16)
        layout.addWidget(self.full_drive)
        row = QHBoxLayout()
        self.quick_btn = QPushButton("Быстрая проверка")
        self.full_btn = QPushButton("Полная проверка")
        self.full_btn.setProperty("primary", True)
        for button in (self.quick_btn, self.full_btn):
            button.setMinimumHeight(34)
            row.addWidget(button, 1)
        layout.addLayout(row)
        self.details_btn = QToolButton()
        self.details_btn.setText("Что входит в проверку")
        self.details_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.details_btn.setArrowType(Qt.ArrowType.RightArrow)
        self.details_btn.setCheckable(True)
        self.details_btn.toggled.connect(self._show_details)
        layout.addWidget(self.details_btn, 0, Qt.AlignmentFlag.AlignLeft)
        self.scan_details = QWidget()
        details = QVBoxLayout(self.scan_details)
        details.setContentsMargins(0, 0, 0, 0)
        details.setSpacing(8)
        full_description = (
            "Полная: все папки и файлы выбранного диска; на флешках — также вирусы-ярлыки "
            "и autorun.inf. Дополнительно: автозапуск, память процессов, уязвимые драйверы, "
            "расширения браузеров, BCD и политики реестра. В папках игр Steam, Epic, Unity "
            "и Unreal проверяются только программы и библиотеки. Найденное сохраняется "
            "в журнале защиты. Расписание задаётся в настройках.")
        details.addWidget(_label(full_description, "hint"))
        self.full_btn.setToolTip(full_description)
        self.quick_hint = _label(
            "Быстрая: системные папки Windows, System32, System32\\drivers и SysWOW64 "
            "(файлы до 16 МБ, без вложенных папок), Windows\\Temp, автозапуск и память "
            "процессов. Доступна для системного диска.", "hint")
        self.quick_btn.setToolTip(self.quick_hint.text())
        details.addWidget(self.quick_hint)
        self.scan_details.hide()
        layout.addWidget(self.scan_details)
        self.full_progress = QProgressBar()
        self.full_progress.setRange(0, 0)
        self.full_progress.setTextVisible(False)
        self.full_progress.setFixedHeight(6)
        self.full_progress.hide()
        layout.addWidget(self.full_progress)
        self.full_status = _label("", "hint")
        self.full_status.hide()
        layout.addWidget(self.full_status)
        self.grid.addWidget(self.scan_card, 0, 1)
        self.grid.setColumnStretch(0, 1)
        self.grid.setColumnStretch(1, 1)
        root.addLayout(self.grid)

        self.schedule_bar = QFrame()
        self.schedule_bar.setObjectName("scheduleBar")
        self.schedule_bar.setStyleSheet(
            "QFrame#scheduleBar { background: rgba(214, 137, 16, 0.12); "
            "border: 1px solid rgba(214, 137, 16, 0.55); border-radius: 8px; }")
        bar = QVBoxLayout(self.schedule_bar)
        bar.setContentsMargins(14, 10, 14, 10)
        self.schedule_label = _label("")
        bar.addWidget(self.schedule_label)
        buttons = QHBoxLayout()
        self.schedule_now_btn = QPushButton("Начать сейчас")
        self.schedule_postpone_btn = QPushButton("Отложить на час")
        self.schedule_skip_btn = QPushButton("Пропустить")
        for button in (self.schedule_now_btn, self.schedule_postpone_btn, self.schedule_skip_btn):
            buttons.addWidget(button)
        buttons.addStretch()
        bar.addLayout(buttons)
        self.schedule_bar.hide()
        root.addWidget(self.schedule_bar)

        self.events_card, layout, heading = _card("События защиты")
        self.log_count = _label("0 событий", "badge", wrap=False)
        heading.addWidget(self.log_count)
        row = QHBoxLayout()
        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText("Поиск по пути или сообщению")
        self.log_search.setClearButtonEnabled(True)
        self.log_search.setAccessibleName("Поиск в ленте событий защиты")
        self.show_ok = QCheckBox("Показывать OK")
        self.show_ok.setChecked(True)
        self.clear_log_btn = QPushButton("Очистить ленту")
        self.clear_log_btn.setToolTip("Убрать строки текущей сессии. Сохранённые находки "
                                      "в журнале защиты не удаляются.")
        row.addWidget(self.log_search, 1)
        row.addWidget(self.show_ok)
        row.addWidget(self.clear_log_btn)
        layout.addLayout(row)
        self.protect_log = ProtectionLog()
        self.protect_log.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.protect_log.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.protect_log.setAlternatingRowColors(True)
        self.protect_log.setMinimumHeight(120)
        self.protect_log.counts_changed.connect(self._log_counts)
        layout.addWidget(self.protect_log, 1)
        footer = QHBoxLayout()
        self.log_hint = _label(
            "Текущая сессия. Действия — правый клик.", "hint")
        self.journal_btn = QPushButton("Журнал защиты")
        self.journal_btn.clicked.connect(lambda: self.open_journal.emit())
        footer.addWidget(self.log_hint, 1)
        footer.addWidget(self.journal_btn)
        layout.addLayout(footer)
        self.log_search.textChanged.connect(self._filter_log)
        self.show_ok.toggled.connect(self._filter_log)
        self.clear_log_btn.clicked.connect(self.protect_log.clear)
        root.addWidget(self.events_card, 1)

        # Невидимые статусы остаются у своего QWidget-владельца для MainWindow.
        self._status_widgets = QWidget(self)
        self._status_widgets.hide()
        for name in ("decoys_label", "usb_label", "launch_label", "stealer_label",
                     "amsi_label", "pslog_label", "memwatch_label"):
            setattr(self, name, QLabel(self._status_widgets))
        self.decoys_btn = QPushButton("Открыть папку", self._status_widgets)
        self._ready = True
        self._apply_colors()
        self.set_running(False)
        from ui.widgets import guard_wheel
        guard_wheel(self)

    def _show_details(self, on):
        self.scan_details.setVisible(on)
        self.details_btn.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)

    def _folders_changed(self, *args):
        if not isValid(self.watch_list) or not isValid(self.folder_count):
            return  # Qt сбрасывает модель и при уничтожении дочернего списка.
        count = self.watch_list.count()
        ending = "папок" if 11 <= count % 100 <= 14 else (
            "папка" if count % 10 == 1 else "папки" if count % 10 in (2, 3, 4) else "папок")
        self.folder_count.setText(f"{count} {ending}")

    def _filter_log(self, *args):
        self.protect_log.set_filter(self.log_search.text(), self.show_ok.isChecked())

    def _log_counts(self, shown, total):
        self.log_count.setText(f"Событий: {total}" if shown == total else f"Показано {shown} из {total}")

    def _apply_colors(self):
        palette = self.palette()
        text, base = palette.color(QPalette.ColorRole.WindowText), palette.color(QPalette.ColorRole.Base)
        def mix(weight):
            return QColor(*(round(a * weight + b * (1 - weight))
                            for a, b in zip(text.getRgb()[:3], base.getRgb()[:3]))).name()
        self.setStyleSheet(STYLE.replace("__MUTED__", mix(0.75)).replace("__BORDER__", mix(0.2)))
        self.set_running(self._running)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and getattr(self, "_ready", False):
            self._ready = False  # QSS может прислать вложенное событие палитры.
            try:
                self._apply_colors()
            finally:
                self._ready = True

    def set_running(self, running):
        self._running = running
        dark = self.palette().color(QPalette.ColorRole.Window).lightness() < 128
        color = QColor(("#71cf96" if dark else "#237943") if running else
                       ("#e6b45e" if dark else "#9a650f"))
        rgba = f"rgba({color.red()}, {color.green()}, {color.blue()}"
        self.hero.setStyleSheet(
            f"QFrame#protectionHero {{ background: {rgba}, 0.09); "
            f"border: 1px solid {rgba}, 0.32); border-radius: 12px; }}")
        icon = QStyle.StandardPixmap.SP_DialogApplyButton if running else QStyle.StandardPixmap.SP_MessageBoxWarning
        self.hero_icon.setPixmap(self.style().standardIcon(icon).pixmap(36, 36))
        self.hero_title.setText("Защита включена" if running else "Защита выключена")
        self.hero_title.setStyleSheet(
            f"font-size: 15pt; font-weight: 600; color: {color.name()}; background: transparent;")
        self.protect_status.setStyleSheet("background: transparent;")
        self.protect_btn.setText("Выключить защиту" if running else "Включить защиту")
        self.usb_label.setText("Проверяются при подключении, вирус-ярлык лечится сразу."
                               if running else "Не проверяются: защита выключена.")
        if not running:
            self.launch_label.setText("Не проверяется: защита выключена.")
            self.stealer_label.setText("Не охраняются: защита выключена.")
            self.amsi_label.setText("Не проверяются: защита выключена.")
            self.pslog_label.setText("Не проверяется: защита выключена.")
            self.memwatch_label.setText("Не проверяется: защита выключена.")
