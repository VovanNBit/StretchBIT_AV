import time

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QProgressBar, QPushButton, QSizePolicy, QSpinBox, QTableWidget, QTableWidgetItem,
    QToolTip, QVBoxLayout, QWidget,
)

import appinfo
import ui.handlers  # noqa: F401  (регистрирует обработчики кнопок)
from ui import cards, settings as cfg
from ui.icons import icon
from ui.debug_mode import RemoteGate
from ui.loader import child, load_ui
from ui.registry import FEATURES, HANDLERS
from ui.theme import THEMES as THEME_LIST, THEME_IDS as THEMES


def run_feature(widget, window, feature, handler) -> None:
    """Запуск инструмента: запрет, заглушка «в разработке», ошибка — сообщением."""
    from ui import access
    button_id = next((k for k, v in FEATURES.items() if v is feature), "")
    if not access.allowed(button_id):
        if hasattr(window, "tool_blocked") and button_id in access.TOOL_LOCKS:
            if window.tool_blocked(button_id):
                return
        elif not access.request(button_id, widget):
            return
    if handler is None:
        QMessageBox.information(
            widget, feature.title, f"Функция в разработке.\n\nПлан:\n{feature.plan}")
        return
    try:
        handler(window)
    except Exception as e:  # ошибка в функции не должна ронять программу
        QMessageBox.critical(widget, feature.title, f"Ошибка: {e}")


def bind_features(widget, ui_root, window) -> None:
    """Привязывает кнопки из ui/registry.py, найденные на странице, к их обработчикам."""
    for button_id, feature in FEATURES.items():
        button = ui_root.findChild(QPushButton, button_id)
        if button is None:  # этой кнопки нет на данной странице
            continue
        handler = HANDLERS.get(button_id)
        if handler is None:
            button.setText(f"{button.text()}   (скоро)")
        button.setToolTip(feature.plan)
        button.clicked.connect(
            lambda checked=False, f=feature, h=handler: run_feature(widget, window, f, h))


class _UiPage(QWidget):
    """Страница, внешний вид которой загружается из .ui-файла."""
    UI_NAME = ""

    def __init__(self):
        super().__init__()
        self.ui = load_ui(self.UI_NAME, self)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.ui)
        self.ui.layout().setContentsMargins(20, 12, 20, 16)
        for group in self.ui.findChildren(QFrame):
            if group.objectName().startswith("card"):
                group.setProperty("card", True)
                group.layout().setContentsMargins(16, 12, 16, 12)
            if group.objectName().endswith("Line"):
                group.setProperty("line", True)
                group.setFixedHeight(1)
        for lab in self.ui.findChildren(QLabel):
            name = lab.objectName()
            for prefix, role in (("lblTitle", "pageTitle"), ("title", "cardTitle"),
                                 ("badge", "badge"), ("hint", "hint"), ("value", "value")):
                if name.startswith(prefix):
                    lab.setProperty("role", role)
                    break
        cards.style(self.ui)

    def _label(self, name):
        return child(self.ui, QLabel, name)

    def _button(self, name, picture="", primary=False):
        btn = child(self.ui, QPushButton, name)
        btn.setMinimumHeight(34)
        if picture:
            btn.setIcon(icon(picture, "#ffffff" if primary else "#8199b3"))
            btn.setIconSize(QSize(16, 16))
        if primary:
            btn.setProperty("primary", True)
        return btn

    def _picture(self, name, picture, size=20, color="#4196ef"):
        lab = self._label(name)
        lab.setFixedSize(size, size)
        lab.setPixmap(icon(picture, color, size).pixmap(size, size))


class DashboardPage(_UiPage):
    UI_NAME = "dashboard_page"
    quick_scan = Signal()
    toggle_protection = Signal()
    check_updates = Signal()
    update_databases = Signal()
    open_processes = Signal()
    open_scan = Signal()
    open_journal = Signal()

    def __init__(self):
        super().__init__()
        names = {"protection": "Protection", "network": "Network", "quarantine": "Quarantine",
                 "whitelist": "Whitelist", "last_scan": "LastScan", "databases": "Databases"}
        self.labels = {key: self._label("lbl" + name) for key, name in names.items()}
        for name in names.values():
            if name != "Databases":
                self._label("lbl" + name).setProperty("role", "value")
                self._label("caption" + name).setProperty("role", "body")
        self.labels["databases"].setProperty("role", "hint")
        self._picture("iconDb", "db", 24)
        for name, picture in (("Protection", "shield"), ("Network", "globe"),
                              ("LastScan", "clock"), ("Box", "box")):
            self._picture("icon" + name, picture, 17, "#8199b3")
        self.btn_protection = self._button("btnStartProtection")
        self.btn_protection.setMinimumWidth(170)
        self.ui.layout().removeWidget(self.btn_protection)
        self.hero = cards.Banner(self.btn_protection)
        self.ui.layout().insertWidget(1, self.hero)
        self.btn_protection.clicked.connect(lambda: self.toggle_protection.emit())
        for name, signal, picture in (
                ("btnQuickScan", self.quick_scan, "scan"), ("btnScanPath", self.open_scan, "folder"),
                ("btnOpenProcesses", self.open_processes, "pulse"), ("btnOpenJournal", self.open_journal, "list"),
                ("btnCheckUpdates", self.check_updates, "refresh"), ("btnAllEvents", self.open_journal, "")):
            self._button(name, picture, name == "btnQuickScan").clicked.connect(
                lambda checked=False, s=signal: s.emit())

        self.events = child(self.ui, QTableWidget, "tableEvents")
        self.events.setColumnCount(3)
        self.events.setHorizontalHeaderLabels(["Время", "Уровень", "Событие"])
        self.events.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.events.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.events.setColumnWidth(0, 115)
        self.events.setColumnWidth(1, 154)
        self.events.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.events.horizontalHeader().setStretchLastSection(True)
        self.events.verticalHeader().hide()
        self.events.verticalHeader().setDefaultSectionSize(33)
        self.events.setShowGrid(False)
        self.events.setWordWrap(False)
        self.events.setAlternatingRowColors(True)
        self.events.setMinimumHeight(180)
        self.db_bar = QProgressBar()
        self.db_bar.setRange(0, 1000)
        self.db_bar.setTextVisible(False)
        self.db_bar.setFixedHeight(8)
        self.db_bar.hide()
        child(self.ui, QFrame, "cardDatabases").layout().addWidget(self.db_bar)
        self.btn_update = self._button("btnUpdate", "refresh")
        self.btn_update.setMinimumWidth(130)
        self.btn_update.setToolTip("Скачать свежие хэши, правила YARA и адреса C2")
        self.btn_update.clicked.connect(lambda: self.update_databases.emit())
        self._db_dots = 0
        self._db_timer = QTimer(self)
        self._db_timer.setInterval(450)
        self._db_timer.timeout.connect(self._tick_db_dots)

    def _tick_db_dots(self) -> None:
        self._db_dots = self._db_dots % 3 + 1
        self.labels["databases"].setText("Обновляются" + "." * self._db_dots)

    def set_db_progress(self, value: float) -> None:
        """Доля готовности обновления баз (0..1)."""
        self.db_bar.setValue(int(max(0.0, min(1.0, value)) * 1000))

    def _show_db_updating(self, on: bool, value: float = 0.0) -> None:
        self.db_bar.setVisible(on)
        if on:
            self.set_db_progress(value)
            if not self._db_timer.isActive():
                self._db_dots = 0
                self._tick_db_dots()
                self._db_timer.start()
        else:
            self._db_timer.stop()

    def set_button_visible(self, name: str, on: bool) -> None:
        """Кнопка быстрого действия (скрывается, если её инструмент запрещён)."""
        child(self.ui, QPushButton, name).setVisible(on)
        if name == "btnOpenJournal":
            child(self.ui, QPushButton, "btnAllEvents").setVisible(on)

    def refresh(self, info: dict) -> None:
        for key, yes, no in (("protection", "Включена", "Выключена"), ("network", "Включён", "Выключен")):
            self.labels[key].setText(yes if info[key] else no)
            cards.tone(self.labels[key], "good" if info[key] else "bad")
        self.labels["quarantine"].setText(str(info["quarantine"]))
        self.labels["whitelist"].setText(str(info["whitelist"]))
        self.labels["last_scan"].setText(info["last_scan"] or "ещё не выполнялась")
        self.btn_protection.setText(
            "Выключить защиту" if info["protection"] else "Включить защиту")

        updated = info.get("db_updated") or 0
        partial = info.get("db_partial", False)
        stale = not updated or time.time() - updated > 3 * 86400
        updating = bool(info.get("db_updating"))
        self._show_db_updating(updating, info.get("db_progress") or 0.0)
        self.btn_update.setEnabled(not updating)
        if not updating:
            label = "обновлены частично" if partial else "обновлены"
            self.labels["databases"].setText(
                time.strftime(f"{label} %d.%m.%Y %H:%M", time.localtime(updated)) if updated
                else "ещё не обновлялись")
        fresh = self._label("lblFresh")
        fresh.setText("" if updating else "Частично" if partial else "Требуют обновления" if stale else "Актуальны")
        cards.tone(fresh, "warn" if stale or partial else "good")
        if not info["protection"]:
            self.hero.set_state("Защита выключена", "Новые и изменённые файлы не проверяются. "
                                "Включите защиту для автоматической проверки.", "bad", "warning")
        elif stale and not updating:
            self.hero.set_state("Компьютер под защитой", "Базы требуют обновления. Они обновятся "
                                "автоматически, когда будет доступна сеть.", "warn", "warning")
        else:
            self.hero.set_state("Компьютер под защитой", info.get("protection_text")
                                or "Новые и изменённые файлы проверяются автоматически.", "good", "check")

        events = info.get("events") or []
        self._label("badgeEvents").setText(f"За сеанс: {len(events)}" if len(events) < 8 else "Последние 8")
        self.events.setRowCount(len(events))
        self._label("hintEvents").setText("События защиты, проверок и обновлений." if events else "Событий пока нет")
        levels = {"threat": ("Угроза", "warning", "#df625c"), "error": ("Ошибка", "warning", "#df625c"),
                  "warning": ("Предупреждение", "warning", "#d89229")}
        for row, (when, text, level) in enumerate(events):
            title, picture, color = levels.get(level, ("Информация", "list", "#4196ef"))
            for col, value in enumerate((when, title, text)):
                item = QTableWidgetItem(value)
                if col == 1:
                    item.setIcon(icon(picture, color))
                    item.setForeground(QColor(color))
                self.events.setItem(row, col, item)


class ToolsPage(_UiPage):
    UI_NAME = "tools_page"
    GROUPS = (("Detect", "#e59367"), ("Analysis", "#4196ef"), ("Recovery", "#46b77b"))
    TILES = {
        "btnAutoruns": ("play", "Сканер автозапуска", "Что запускается вместе с Windows"),
        "btnMemoryDeep": ("chip", "Память процессов", "RWX-регионы, модули и внедрённый код"),
        "btnUsb": ("usb", "USB-накопители", "Проверка флешек и восстановление файлов"),
        "btnDrivers": ("drive", "Уязвимые драйверы", "Проверка драйверов по базе LOLDrivers"),
        "btnExtensions": ("ext", "Расширения браузеров", "Права расширений и уведомления сайтов"),
        "btnFileAnalyzer": ("scan", "Файл или папка", "Анализ содержимого без запуска файла"),
        "btnProcessManager": ("pulse", "Диспетчер процессов", "Процессы, подписи, память и сеть"),
        "btnLinkCheck": ("link", "Проверка ссылки", "Проверка адреса и файла по ссылке"),
        "btnPasswordLeak": ("key", "Проверка пароля", "Поиск совпадений в известных утечках"),
        "btnVpn": ("globe", "VPN", "Подключение и выбор профиля"),
        "btnRestorePoint": ("undo", "Точка восстановления", "Создание снимка состояния Windows"),
        "btnSfcDism": ("tool", "Целостность Windows", "Проверка и восстановление через SFC и DISM"),
        "btnSystemChecks": ("monitor", "Проверка системы", "Файл hosts, прокси и политики Windows"),
        "btnUndoJournal": ("list", "Журнал действий", "Просмотр и отмена изменений"),
    }

    def __init__(self, window):
        super().__init__()
        bind_features(self, self.ui, window)
        self._locks = {}
        self._groups = {}
        for group, color in self.GROUPS:
            frame = child(self.ui, QFrame, "card" + group)
            frame.setMinimumWidth(254)
            buttons = frame.findChildren(QPushButton)
            self._groups[group] = (frame, buttons)
            for button in buttons:
                picture, name, about = self.TILES[button.objectName()]
                button.setAccessibleName(name)
                button.setAccessibleDescription(about)
                button.setText("")
                button.setProperty("tile", True)
                button.setMinimumHeight(93)
                button.setCursor(Qt.CursorShape.PointingHandCursor)
                row = QHBoxLayout(button)
                row.setContentsMargins(14, 7, 13, 7)
                row.setSpacing(13)
                row.addWidget(cards.glyph(picture, 22, color))
                text = QVBoxLayout()
                text.setSpacing(5)
                title = cards.label(name, "value", True)
                text.addStretch()
                heading = QHBoxLayout()
                heading.addWidget(title, 1)
                lock = cards.glyph("lock", 15, "#8596aa")
                lock.hide()
                heading.addWidget(lock)
                text.addLayout(heading)
                text.addWidget(cards.label(about, "hint", True))
                text.addStretch()
                row.addLayout(text, 1)
                cards.transparent_children(button)
                self._locks[button.objectName()] = lock
        self.search = child(self.ui, QLineEdit, "toolSearch")
        self.search.setPlaceholderText("Найти инструмент по названию или описанию")
        self.search.setClearButtonEnabled(True)
        self.search.addAction(icon("search", "#8199b3"), QLineEdit.ActionPosition.LeadingPosition)
        self.search.textChanged.connect(self._filter)
        self._filter("")
        self.apply_access()

    def _filter(self, text):
        query = text.casefold().strip()
        total = 0
        for group, (frame, buttons) in self._groups.items():
            count = 0
            for btn in buttons:
                _, name, about = self.TILES[btn.objectName()]
                match = query in f"{name} {about} {FEATURES[btn.objectName()].title}".casefold()
                btn.setVisible(match)
                count += match
            total += count
            frame.setVisible(bool(count))
            self._label("badge" + group).setText(str(count))
        self._label("badgeCount").setText(f"Найдено: {total}" if query else f"{total} инструментов")
        self._label("hintEmpty").setVisible(not total)

    def apply_access(self) -> None:
        """Для заблокированных инструментов можно запросить временный доступ."""
        from ui import access
        for button_id in access.TOOL_LOCKS:
            button = self.ui.findChild(QPushButton, button_id)
            if button is not None:
                allowed = access.allowed(button_id)
                button.setEnabled(True)
                button.setToolTip(FEATURES[button_id].plan if allowed else access.LOCKED_TIP)
                if button_id in self._locks:
                    self._locks[button_id].setVisible(not allowed)
                    button.setAccessibleName(self.TILES[button_id][1] + ("" if allowed else ", доступ ограничен"))


class SettingsPage(_UiPage):
    UI_NAME = "settings_page"
    changed = Signal(str, object)  # ключ, новое значение
    advanced_requested = Signal()  # кнопка «Режим администратора»
    info_collected = Signal(str, str)  # путь к архиву, ошибка («» — успех)

    def __init__(self):
        super().__init__()
        ui = self.ui
        self.chk_autostart = child(ui, QCheckBox, "chkAutostart")
        # «Запуск» и «Плановая проверка» — только после пароля, как «Проверка» и «Запреты»
        self.group_startup = child(ui, QGroupBox, "groupStartup")
        self.group_schedule = child(ui, QGroupBox, "groupSchedule")
        self.group_startup.setVisible(False)
        self.group_schedule.setVisible(False)
        self.chk_block_exit = child(ui, QCheckBox, "chkBlockExit")
        self.chk_launcher = child(ui, QCheckBox, "chkPrivilegedLauncher")
        self.lbl_launcher_warning = child(ui, QLabel, "lblLauncherWarning")
        # Брокер — часть backend, а не личная настройка выдачи системного токена.
        self.chk_launcher.hide()
        self.lbl_launcher_warning.hide()
        self.chk_on_top = child(ui, QCheckBox, "chkOnTop")
        self.cmb_theme = child(ui, QComboBox, "cmbTheme")
        self.cmb_theme.clear()  # список тем задаётся в ui/theme.py
        for key, title in THEME_LIST:
            self.cmb_theme.addItem(title, key)
        self.spn_threshold = child(ui, QSpinBox, "spnThreshold")
        self.spn_workers = child(ui, QSpinBox, "spnWorkers")
        self.spn_interval = child(ui, QSpinBox, "spnInterval")
        self.chk_decoys = child(ui, QCheckBox, "chkDecoys")
        self.chk_launch = child(ui, QCheckBox, "chkLaunchGuard")
        self.chk_stealer = child(ui, QCheckBox, "chkStealerGuard")
        self.chk_amsi = child(ui, QCheckBox, "chkAmsi")
        self.chk_pslog = child(ui, QCheckBox, "chkPsLog")
        self.chk_pslog_all = child(ui, QCheckBox, "chkPsLogAll")
        self.chk_memwatch = child(ui, QCheckBox, "chkMemWatch")
        from PySide6.QtWidgets import QTimeEdit
        from scanner import schedule
        self.chk_schedule = child(ui, QCheckBox, "chkSchedule")
        self.cmb_schedule_kind = child(ui, QComboBox, "cmbScheduleKind")
        self.cmb_schedule_period = child(ui, QComboBox, "cmbSchedulePeriod")
        self.time_schedule = child(ui, QTimeEdit, "timeSchedule")
        self.lbl_schedule_next = child(ui, QLabel, "lblScheduleNext")
        self._kinds, self._periods = list(schedule.KINDS), list(schedule.PERIODS)
        self.cmb_schedule_kind.addItems(list(schedule.KINDS.values()))
        self.cmb_schedule_period.addItems(list(schedule.PERIODS.values()))
        self.group_scan = child(ui, QGroupBox, "groupScan")
        self.group_scan.setVisible(False)  # открывается паролем режима отладки
        self.group_locks = child(ui, QGroupBox, "groupLocks")
        self.group_locks.setVisible(False)
        from scanner import cpucores
        from scanner.pool import MODES
        self.cmb_scan_mode = child(ui, QComboBox, "cmbScanMode")
        self.cmb_scan_mode.clear()
        self._modes = list(MODES)
        for key in self._modes:
            count, title, _ = MODES[key]
            self.cmb_scan_mode.addItem(f"{title} ({count} процесса)" if count < 5
                                       else f"{title} ({count} процессов)")
        self.lbl_scan_mode = child(ui, QLabel, "lblScanModeHint")
        self.chk_ecores = child(ui, QCheckBox, "chkEcoresOnly")
        self.lbl_ecores = child(ui, QLabel, "lblEcoresHint")
        ecore_text = ("Если испытываете проблемы с производительностью, включите данный "
                      "параметр, чтобы все процессы проверки работали только на "
                      "энергоэффективных ядрах и не отнимали производительные у игр, "
                      "браузера и других программ. Проверка станет медленнее.")
        if cpucores.efficiency_cpus():
            self.lbl_ecores.setText(ecore_text + " " + cpucores.describe().capitalize() + ".")
        else:
            self.chk_ecores.setEnabled(False)
            self.lbl_ecores.setText("Недоступно: в этом процессоре нет энергоэффективных "
                                    "ядер (" + cpucores.describe() + ").")
        self.chk_ecores.setToolTip(ecore_text)
        self.locks = {key: child(ui, QCheckBox, name) for key, name in (
            ("lock/protection", "chkLockProtection"), ("lock/network", "chkLockNetwork"),
            ("lock/restore_point", "chkLockRestorePoint"), ("lock/sfc_dism", "chkLockSfcDism"),
            ("lock/memory", "chkLockMemory"), ("lock/usb", "chkLockUsb"),
            ("lock/autoruns", "chkLockAutoruns"), ("lock/file_analyzer", "chkLockFileAnalyzer"),
            ("lock/process_manager", "chkLockProcessManager"),
            ("lock/link_check", "chkLockLinkCheck"), ("lock/password_leak", "chkLockPasswordLeak"),
            ("lock/system_checks", "chkLockSystemChecks"), ("lock/journal", "chkLockJournal"),
            ("lock/drivers", "chkLockDrivers"), ("lock/extensions", "chkLockExtensions"),
            ("lock/vpn", "chkLockVpn"))}
        from ui.theme_picker import ThemePicker
        self.general_panel = child(ui, QWidget, "generalPanel")
        self.admin_panel = child(ui, QWidget, "adminPanel")
        self._admin = False
        for panel in (self.general_panel, self.admin_panel):
            panel.layout().setContentsMargins(0, 0, 0, 0)
        for group in (self.group_startup, self.group_schedule, self.group_scan, self.group_locks):
            group.setProperty("section", True)
            group.layout().setSpacing(7)
            group.layout().setContentsMargins(16, 12, 16, 12)
        self.theme_picker = ThemePicker(self.cmb_theme, self._label("badgeTheme"))
        child(ui, QFrame, "cardWindow").layout().insertWidget(1, self.theme_picker)
        self.btn_general = self._button("btnGeneral")
        self.btn_general.clicked.connect(lambda: self._show_admin(False))
        self._picture("iconLock", "lock")
        for frame in ("cardLogin", "cardSupport"):
            child(ui, QFrame, frame).setMinimumHeight(205)
        self.btn_advanced = self._button("btnAdvanced", "shield", True)
        self.btn_advanced.clicked.connect(self.open_admin)
        self._more_scan = child(ui, QWidget, "moreScan")
        self._more_scan.layout().setContentsMargins(0, 0, 0, 0)
        self._more_scan.hide()
        self._more_settings = self._button("moreSettings")
        self._more_settings.setProperty("link", True)
        self._more_settings.clicked.connect(self._toggle_scan_options)
        self._more_locks = self._button("moreLocks")
        self._more_locks.setProperty("link", True)
        self._more_locks.clicked.connect(self._toggle_locks)
        self._expanded = False
        names = {"lock/protection": "Выключение защиты", "lock/network": "Выключение мониторинга сети"}
        for key, box in self.locks.items():
            original = box.text()
            box.setToolTip(original)
            box.setText(names.get(key, original.removeprefix("Запретить инструмент «").removesuffix("»")))
            box.toggled.connect(self._lock_count)
        self._update_locks()
        self.chk_ecores.setText("Использовать только энергоэффективные ядра")
        self.lbl_schedule_next.setProperty("role", "hint")
        self.cmb_schedule_period.currentTextChanged.connect(self._update_period)
        self.chk_schedule.toggled.connect(self._update_period)
        self.lbl_support = self._label("lblSupport")
        self.lbl_support.setProperty("role", "desc")
        self.lbl_support.setText("Локальный технический отчёт об ошибках без сырых журналов, "
                                 "имён и путей файлов, адресов и VPN-профилей.")
        self.btn_collect = self._button("btnCollectInfo", "box")
        self.btn_collect.clicked.connect(self.collect_info)
        self.info_collected.connect(self._on_info_collected)
        self._build_support_group()
        self._all = (self.chk_autostart, self.chk_launcher, self.chk_block_exit,
                     self.chk_on_top, self.cmb_theme, self.spn_threshold,
                     self.spn_workers, self.spn_interval,
                     self.chk_decoys, self.cmb_scan_mode, self.chk_ecores,
                     self.chk_launch, self.chk_stealer, self.chk_amsi,
                     self.chk_pslog, self.chk_pslog_all, self.chk_memwatch,
                     self.chk_schedule, self.cmb_schedule_kind, self.cmb_schedule_period,
                     self.time_schedule, *self.locks.values())
        self.load_values()
        from ui.widgets import guard_wheel
        guard_wheel(ui)  # колесо над полем прокручивает страницу, значение — после щелчка

        self.chk_autostart.toggled.connect(self._on_autostart)
        self.chk_block_exit.toggled.connect(lambda v: self._save("general/block_exit", v))
        self.chk_on_top.toggled.connect(lambda v: self._save("general/on_top", v))
        self.chk_decoys.toggled.connect(lambda v: self._save("protect/decoys", v))
        self.chk_launch.toggled.connect(lambda v: self._save("protect/launch", v))
        self.chk_stealer.toggled.connect(lambda v: self._save("protect/stealer", v))
        self.chk_amsi.toggled.connect(lambda v: self._save("protect/amsi", v))
        self.chk_pslog.toggled.connect(lambda v: self._save("protect/pslog", v))
        self.chk_pslog_all.toggled.connect(lambda v: self._save("protect/pslog_all", v))
        self.chk_memwatch.toggled.connect(lambda v: self._save("protect/memwatch", v))
        self.chk_schedule.toggled.connect(self._on_schedule_enabled)
        self.cmb_schedule_kind.currentIndexChanged.connect(
            lambda i: self._save("schedule/kind", self._kinds[i]))
        self.cmb_schedule_period.currentIndexChanged.connect(self._on_schedule_period)
        self.time_schedule.timeChanged.connect(
            lambda t: self._save("schedule/time", t.toString("HH:mm")))
        self.cmb_theme.currentIndexChanged.connect(
            lambda i: self._save("general/theme", THEMES[i]) if i >= 0 else None)
        self.spn_threshold.valueChanged.connect(lambda v: self._save("scan/threshold", v))
        self.spn_workers.valueChanged.connect(lambda v: self._save("scan/workers", v))
        self.spn_interval.valueChanged.connect(lambda v: self._save("process/interval", v))
        self.cmb_scan_mode.currentIndexChanged.connect(self._on_scan_mode)
        self.chk_ecores.toggled.connect(lambda v: self._save("scan/ecores_only", v))
        for key, box in self.locks.items():
            box.toggled.connect(lambda v, k=key: self._save(k, v))
        # Сброс снимает и запреты. Полномочия перепроверяются после подтверждения.
        self.btn_reset = self._button("btnReset")
        self.btn_reset.clicked.connect(lambda checked=False: self._reset())
        self.set_debug(False)

    def collect_info(self) -> None:
        """Кнопка «Собрать сведения о программе»: куда сохранить — спросить, собрать в фоне
        (локально, с явным выбором состава, без запуска ядер VPN)."""
        from pathlib import Path

        from PySide6.QtCore import QStandardPaths
        from PySide6.QtWidgets import QFileDialog

        from diag import bundle, features
        from ui import diagnostic_report
        options = diagnostic_report.choose(self)
        if options is None:
            return
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить сведения о программе",
                                              str(Path(folder) / bundle.default_name()),
                                              "Архив ZIP (*.zip)")
        if not path:
            return
        self.btn_collect.setEnabled(False)
        self.btn_collect.setText("Собираю сведения...")
        features.begin("settings.collect_info")

        def job():
            try:
                diagnostic_report.collect(Path(path), options)
                features.step("settings.collect_info", "локальный архив сохранён")
                self.info_collected.emit(path, "")
            except Exception as e:  # noqa: BLE001 — показать пользователю
                self.info_collected.emit(path, str(e))

        import threading
        threading.Thread(target=job, daemon=True, name="collect-info").start()

    def _on_info_collected(self, path: str, error: str) -> None:
        from diag import features
        from analyzer import fileops
        self.btn_collect.setEnabled(True)
        self.btn_collect.setText("Собрать сведения о программе")
        features.end_if_active("settings.collect_info", not error, error=error)
        if error:
            QMessageBox.warning(self, "Сведения о программе", f"Не удалось собрать архив: {error}")
            return
        box = QMessageBox(QMessageBox.Icon.Information, "Сведения о программе",
                          f"Архив сохранён:\n{path}\n\nПроверьте содержимое перед ручной передачей "
                          "разработчику. Автоматической отправки нет.", parent=self)
        show = box.addButton("Показать в проводнике", QMessageBox.ButtonRole.ActionRole)
        box.addButton(QMessageBox.StandardButton.Ok)
        box.exec()
        if box.clickedButton() is show:
            fileops.show_in_explorer(path)

    def _toggle_scan_options(self):
        expand = self._more_scan.isHidden()
        self._more_scan.setVisible(expand)
        self._more_settings.setText("Скрыть параметры" if expand else "Дополнительные параметры…")

    def _toggle_locks(self):
        self._expanded = not self._expanded
        self._update_locks()

    def _update_locks(self):
        for i, box in enumerate(self.locks.values()):
            box.setVisible(i < 8 or self._expanded)
        self._more_locks.setText("Свернуть" if self._expanded else "Все ограничения…")

    def _lock_count(self):
        total = sum(box.isChecked() for box in self.locks.values())
        self._label("badgeLocks").setText(f"Включено: {total}")

    def _update_period(self):
        self._label("badgeSchedule").setText(
            self.cmb_schedule_period.currentText() if self.chk_schedule.isChecked() else "Выключена")

    def add_admin_group(self, group: QWidget) -> None:
        """Кнопки пароля используют обработчики DebugPage и в обычной редакции."""
        group.layout().setContentsMargins(0, 0, 0, 0)
        self.group_startup.layout().addWidget(group)
        self.group_startup.layout().addStretch()
        edit = child(group, QPushButton, "btnSetPassword")
        self.admin_banner = cards.Banner(edit)
        self.admin_banner.set_state("Режим администратора", "Доступны защищённые настройки и инструменты "
                                    "StretchBIT.", "info", "shield")
        self.admin_panel.layout().insertWidget(0, self.admin_banner)

    def _build_support_group(self) -> None:
        from diag import support
        self.group_support, layout, _ = cards.card(
            "Дополнительная диагностика", "Отправка недоступна" if not support.SENDING_AVAILABLE else None)
        row = QHBoxLayout()
        self.chk_support_extra = QCheckBox("Разрешить отправку дополнительных журналов")
        self.chk_support_extra.toggled.connect(self._support_toggle)
        row.addWidget(self.chk_support_extra)
        row.addStretch()
        details = QPushButton("Что будет отправляться?")
        details.setProperty("link", True)
        details.clicked.connect(lambda: QMessageBox.information(
            self, "Дополнительная диагностика", support.EXTRA_DETAILS + "\n\n" + support.VPN_DETAILS))
        row.addWidget(details)
        layout.addLayout(row)
        self.btn_support_send = QPushButton("Отправить дополнительные логи")
        self.btn_support_send.clicked.connect(lambda: self._send_support(False))
        self.btn_support_send.setVisible(support.SENDING_AVAILABLE)
        layout.addWidget(self.btn_support_send)
        self.btn_support_vpn = QPushButton("Отправка логов VPN-клиента")
        self.btn_support_vpn.clicked.connect(lambda: self._send_support(True))
        layout.addWidget(self.btn_support_vpn)
        self.admin_panel.layout().addWidget(self.group_support)

    def _support_toggle(self, checked: bool) -> None:
        from diag import support
        allowed = False
        if checked and support.SENDING_AVAILABLE:
            allowed = QMessageBox.question(
                self, "Согласие на дополнительную диагностику", support.EXTRA_DETAILS,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes
        self.chk_support_extra.blockSignals(True)
        self.chk_support_extra.setChecked(allowed)
        self.chk_support_extra.blockSignals(False)
        cfg.set_("support/extra", allowed)
        if not allowed:
            cfg.set_("support/vpn", False)
        self.btn_support_send.setEnabled(allowed and support.SENDING_AVAILABLE)
        self.btn_support_vpn.setVisible(allowed)

    def _send_support(self, vpn: bool) -> None:
        from diag import support
        if not support.SENDING_AVAILABLE or not cfg.get("support/extra"):
            return  # отключённый UI не является единственной проверкой
        if vpn:
            if QMessageBox.question(
                self, "Отдельное согласие на диагностику VPN", support.VPN_DETAILS,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                return
            cfg.set_("support/vpn", True)
        QMessageBox.information(self, "Отправка диагностики",
                                support.request_send("vpn" if vpn else "extra"))

    def open_admin(self):
        from ui import access
        if self._admin and access.temporary("settings"):
            self._show_admin(True)
        else:
            self.advanced_requested.emit()

    def _show_admin(self, on: bool):
        on = self._admin and on
        self.general_panel.setVisible(not on)
        self.admin_panel.setVisible(on)
        self.btn_general.setVisible(on)

    def set_debug(self, on: bool) -> None:
        self._admin = on
        for group in (self.group_startup, self.group_schedule, self.group_scan,
                      self.group_locks, self.group_support):
            group.setVisible(on)
        self.btn_advanced.setText("Открыть настройки администратора" if on else "Войти в режим администратора")
        self._show_admin(on)

    def load_values(self) -> None:
        for widget in self._all:
            widget.blockSignals(True)
        self.chk_autostart.setChecked(cfg.autostart_gui_enabled())
        self.chk_block_exit.setChecked(cfg.get("general/block_exit"))
        self.chk_on_top.setChecked(cfg.get("general/on_top"))
        self.chk_decoys.setChecked(cfg.get("protect/decoys"))
        self.chk_launch.setChecked(cfg.get("protect/launch"))
        self.chk_stealer.setChecked(cfg.get("protect/stealer"))
        self.chk_amsi.setChecked(cfg.get("protect/amsi"))
        self.chk_pslog.setChecked(cfg.get("protect/pslog"))
        self.chk_pslog_all.setChecked(cfg.get("protect/pslog_all"))
        self.chk_memwatch.setChecked(cfg.get("protect/memwatch"))
        from PySide6.QtCore import QTime
        from scanner import schedule
        self.chk_schedule.setChecked(cfg.get("schedule/enabled"))
        kind, period = cfg.get("schedule/kind"), cfg.get("schedule/period")
        self.cmb_schedule_kind.setCurrentIndex(self._kinds.index(kind)
                                               if kind in self._kinds else 0)
        self.cmb_schedule_period.setCurrentIndex(self._periods.index(period)
                                                 if period in self._periods else 0)
        hours, minutes = schedule.parse_time(cfg.get("schedule/time"))
        self.time_schedule.setTime(QTime(hours, minutes))
        self._schedule_widgets(self.chk_schedule.isChecked())
        theme = cfg.get("general/theme")
        self.cmb_theme.setCurrentIndex(THEMES.index(theme) if theme in THEMES else 0)
        self.spn_threshold.setValue(cfg.get("scan/threshold"))
        self.spn_workers.setValue(cfg.get("scan/workers"))
        self.spn_interval.setValue(cfg.get("process/interval"))
        mode = cfg.get("scan/mode")
        self.cmb_scan_mode.setCurrentIndex(self._modes.index(mode) if mode in self._modes else 1)
        self._show_mode_hint()
        self.chk_ecores.setChecked(cfg.get("scan/ecores_only") and self.chk_ecores.isEnabled())
        for key, box in self.locks.items():
            box.setChecked(cfg.get(key))
        self.theme_picker.select(self.cmb_theme.currentIndex())
        self._update_period()
        self._lock_count()
        for widget in self._all:
            widget.blockSignals(False)
        from diag import support
        self.chk_support_extra.blockSignals(True)
        self.chk_support_extra.setChecked(cfg.get("support/extra") and support.SENDING_AVAILABLE)
        self.chk_support_extra.blockSignals(False)
        self.chk_support_extra.setEnabled(support.SENDING_AVAILABLE)
        self.btn_support_send.setEnabled(support.SENDING_AVAILABLE and self.chk_support_extra.isChecked())
        self.btn_support_vpn.setEnabled(support.SENDING_AVAILABLE)
        self.btn_support_vpn.setVisible(self.chk_support_extra.isChecked())

    def _schedule_widgets(self, on: bool) -> None:
        for w in (self.cmb_schedule_kind, self.cmb_schedule_period, self.time_schedule):
            w.setEnabled(on)

    def _restart_schedule(self) -> None:
        """Отсчёт заново: первая проверка — в ближайшее выбранное время."""
        cfg.set_("schedule/last_run", 0.0)
        cfg.set_("schedule/postponed", 0.0)

    def _on_schedule_enabled(self, on: bool) -> None:
        self._schedule_widgets(on)
        if on:
            self._restart_schedule()
        self._save("schedule/enabled", on)

    def _on_schedule_period(self, index: int) -> None:
        self._save("schedule/period", self._periods[index])

    def set_schedule_text(self, text: str) -> None:
        self.lbl_schedule_next.setText(text)

    def _show_mode_hint(self) -> None:
        from scanner.pool import MODES
        key = self._modes[max(0, self.cmb_scan_mode.currentIndex())]
        count, title, hint = MODES[key]
        self.lbl_scan_mode.setText(f"{title}: {hint[0].lower() + hint[1:]}. Каждый процесс "
                                   f"занимает одно ядро и около 70 МБ памяти на время проверки.")

    def _on_scan_mode(self, index: int) -> None:
        self._show_mode_hint()
        self._save("scan/mode", self._modes[index])

    def _save(self, key: str, value) -> None:
        cfg.set_(key, value)
        self.changed.emit(key, value)

    def _on_autostart(self, checked: bool) -> None:
        previous = cfg.autostart_gui_enabled()
        try:
            cfg.set_("startup/autostart", checked)
            # задание входа есть всегда (возврат сети после VPN): меняется только его режим —
            # вся программа (--autostart) или лёгкий возврат сети (--recover-network)
            cfg.set_autostart(True)
        except OSError as e:
            cfg.set_("startup/autostart", previous)
            QMessageBox.warning(self, "Автозапуск", f"Не удалось изменить автозапуск: {e}")
            self.chk_autostart.blockSignals(True)
            self.chk_autostart.setChecked(previous)
            self.chk_autostart.blockSignals(False)

    def _reset(self) -> None:
        from ui import access
        if not self._admin:
            self.advanced_requested.emit()
        if not self._admin or not access.temporary("settings"):
            return
        answer = QMessageBox.question(self, "Настройки", "Вернуть все настройки по умолчанию?")
        if answer != QMessageBox.StandardButton.Yes or not self._admin or not access.temporary("settings"):
            return
        cfg.reset()
        try:
            cfg.set_autostart(True)  # задание всегда есть; после сброса — лёгкий --recover-network
        except OSError:
            pass
        self.load_values()
        for key in ("general/on_top", "general/theme", "scan/threshold", "scan/mode",
                    "protect/decoys", "schedule/enabled", *self.locks):
            self.changed.emit(key, cfg.get(key))


class AboutPage(_UiPage):
    UI_NAME = "about_page"

    def __init__(self):
        super().__init__()
        ui = self.ui
        logo = QApplication.windowIcon()
        if not logo.isNull():
            self._label("lblIcon").setPixmap(logo.pixmap(62, 62))
        name = self._label("lblAppName")
        name.setText(appinfo.APP_NAME)
        name.setStyleSheet("font-size:17pt; font-weight:600;")
        import platform
        arch = platform.machine().replace("AMD64", "x64")
        self._label("hintVersion").setText(f"Версия {appinfo.VERSION}   ·   Windows {arch}")
        self._button("btnRepo", "open").clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(appinfo.REPO_URL)))
        self.support = self._button("btnSupport")
        self.support.setIcon(icon("heart", "#f06e98"))
        self.support.setToolTip("Открыть страницу поддержки автора в браузере" if appinfo.SUPPORT_URL.strip()
                                else "Ссылка для поддержки автора пока не добавлена.")
        self.support.clicked.connect(self._open_support)
        description = self._label("hintDescription")
        description.setText("StretchBIT помогает находить вредоносные программы и отслеживать изменения в Windows.")
        description.setToolTip(appinfo.DESCRIPTION)
        features = child(ui, QFrame, "cardAbout").layout()
        for picture, text in zip(("shield", "scan", "globe", "chip", "usb", "undo"), appinfo.FEATURES):
            row = QHBoxLayout()
            row.setSpacing(12)
            row.addWidget(cards.glyph(picture, 19))
            row.addWidget(cards.label(text, "body", True), 1)
            features.addLayout(row)
        self._label("hintThesis").setText(appinfo.THESIS + ".")
        author = f"<b>Автор:</b> {appinfo.AUTHOR}"
        if appinfo.ORGANIZATION:
            author += f"<br>{appinfo.ORGANIZATION}"
        author += f"<br><b>Год:</b> {appinfo.YEAR}"
        self._label("lblAuthor").setText(author)
        for key in ("Window", "Terminal", "Chip"):
            self._picture("icon" + key, key.lower(), 17, "#8199b3")
        components = self._label("hintComponents")
        components.setText("Библиотеки: yara-python, pefile, capstone, psutil и watchdog.")
        components.setToolTip(appinfo.COMPONENTS)
        self._picture("iconNote", "warning", 25, "#dc9b32")
        self.note = child(ui, QFrame, "note")
        self.note.setProperty("banner", "warn")
        self.note.layout().setContentsMargins(18, 14, 18, 14)
        self._label("titleNote").setProperty("tone", "warn")
        self._label("lblDisclaimer").setText(appinfo.DISCLAIMER)
        self._admin_groups: list[QWidget] = []

    def _open_support(self):
        raw = appinfo.SUPPORT_URL.strip()
        url = QUrl(raw, QUrl.ParsingMode.StrictMode)
        if not raw:
            message = "Ссылка для поддержки автора пока не добавлена."
        elif not url.isValid() or url.scheme() != "https" or not url.host() or url.userInfo():
            message = "Ссылка для поддержки автора указана неверно."
        elif not QDesktopServices.openUrl(url):
            message = "Не удалось открыть страницу поддержки в браузере."
        else:
            return
        QToolTip.showText(self.support.mapToGlobal(self.support.rect().bottomLeft()), message, self.support)

    def add_admin_group(self, group: QWidget) -> None:
        """Раздел, видный только в режиме администратора (отчёт о работе программы)."""
        layout = self.ui.layout()  # сразу под карточками, до распорки внизу страницы
        layout.insertWidget(layout.indexOf(self.note) + 1, group)
        group.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        group.setVisible(False)
        self._admin_groups.append(group)

    def set_admin(self, on: bool) -> None:
        for group in self._admin_groups:
            group.setVisible(on)


class DebugPage(_UiPage):
    """Служебная страница: только в тестовой версии, в режиме администратора. Раздел
    «Пароль администратора» (group_access) создаётся здесь, а показывается на странице
    «Настройки» — во всех версиях, тоже только в режиме администратора."""
    UI_NAME = "debug_page"
    settings_requested = Signal()
    password_changed = Signal(bool)  # True: пароль задан

    def __init__(self, window, gate: RemoteGate | None = None):
        super().__init__()
        self.gate = gate
        for key, picture in (("Hashes", "db"), ("Rules", "list"), ("C2", "network")):
            stat = child(self.ui, QFrame, "stat" + key)
            stat.setProperty("role", "inset")
            stat.layout().setContentsMargins(18, 16, 18, 16)
            self._picture("icon" + key, picture, 26)
            self._label("lbl" + key).setProperty("role", "number")
        for key, picture in (("Research", "scan"), ("Report", "pulse"), ("FalsePositives", "search")):
            child(self.ui, QWidget, "row" + key).layout().setContentsMargins(5, 14, 2, 14)
            self._picture("icon" + key, picture, 25)
            self._label("hint" + key).setProperty("role", "desc")
            btn = self._button("btn" + key)
            btn.setMinimumWidth(113)
            btn.setAccessibleName(self._label("title" + key).text())
        self._button("btnSettings").clicked.connect(lambda: self.settings_requested.emit())
        self.lbl_hashes = child(self.ui, QLabel, "lblHashes")
        self.lbl_rules = child(self.ui, QLabel, "lblRules")
        self.lbl_c2 = child(self.ui, QLabel, "lblC2")
        self.lbl_updated = child(self.ui, QLabel, "lblUpdated")
        self.lbl_password = child(self.ui, QLabel, "lblPasswordState")
        self.btn_set_password = child(self.ui, QPushButton, "btnSetPassword")
        self.btn_remove_password = child(self.ui, QPushButton, "btnRemovePassword")
        self.btn_set_password.clicked.connect(lambda checked=False: self.set_password())
        self.btn_remove_password.clicked.connect(lambda checked=False: self.remove_password())
        bind_features(self, self.ui, window)
        self.update_password_state()
        self.group_access = child(self.ui, QGroupBox, "groupAccess")
        self.lbl_password.setWordWrap(True)
        self.lbl_password.setProperty("role", "hint")

    def update_password_state(self) -> None:
        try:
            own = self.gate is not None and self.gate.has_own_password()
        except (OSError, ValueError):
            self.lbl_password.setText("Пароль недоступен: подключите обновлённое системное ядро.")
            self.btn_set_password.setEnabled(False)
            self.btn_remove_password.setEnabled(False)
            return
        self.btn_set_password.setText("Сменить свой пароль" if own else "Добавить свой пароль")
        self.btn_set_password.setEnabled(self.gate is not None)
        self.btn_remove_password.setText("Снять пароль через UAC")
        self.btn_remove_password.setEnabled(own)
        if own:
            self.lbl_password.setText(
                "Пароль задан. Для смены введите текущий пароль. "
                "Администратор Windows может снять пароль через UAC.")
        else:
            self.lbl_password.setText(
                "Пароль не задан. Вход в режим администратора подтверждается через Windows (UAC).")

    def _current_password(self):
        from ui.passworddialogs import PasswordDialog, secret_form
        dialog = PasswordDialog(self, title="Подтвердите текущий пароль", recovery=False)
        with secret_form(dialog):
            while dialog.exec() == QDialog.DialogCode.Accepted:
                typed = dialog.edit.text()
                dialog.edit.clear()
                try:
                    if self.gate.verify(typed):
                        return typed
                    raise PermissionError("Неверный текущий пароль")
                except (OSError, ValueError) as error:
                    typed = ""
                    QMessageBox.warning(self, "Пароль", str(error))
        return None

    def set_password(self) -> None:
        from ui.passworddialogs import PasswordDialog, secret_form
        try:
            changing = self.gate.has_own_password()
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Пароль", str(error))
            return
        current = self._current_password() if changing else None
        if changing and current is None:
            return
        title = "Сменить свой пароль" if changing else "Добавить свой пароль"
        dialog = PasswordDialog(self, title=title, new=True)
        with secret_form(dialog):
            while dialog.exec() == QDialog.DialogCode.Accepted:
                try:
                    if changing:
                        self.gate.change(current, dialog.edit.text())
                    else:
                        self.gate.create(dialog.edit.text())
                except ValueError as error:
                    dialog.edit.clear()
                    QMessageBox.warning(self, "Пароль", str(error))
                    continue
                except OSError as error:
                    dialog.edit.clear()
                    QMessageBox.warning(self, "Пароль", str(error))
                    return
                current = None
                dialog.edit.clear()
                self.update_password_state()
                self.password_changed.emit(True)
                text = "Пароль успешно изменён." if changing else "Пароль успешно добавлен."
                QMessageBox.information(self, "Пароль", text)
                return

    def remove_password(self) -> None:
        from ui.passworddialogs import recover
        if recover(self):
            self.update_password_state()
            self.password_changed.emit(False)

    def refresh(self, hashes: int, rules: int, rule_files: int, c2: int = 0,
                updated: float = 0, md5: int = 0) -> None:
        for label, number in ((self.lbl_hashes, hashes), (self.lbl_rules, rules), (self.lbl_c2, c2)):
            label.setText(f"{number:,}".replace(",", " "))
        self._label("hintHashes").setText("Хэшей файлов")
        self.lbl_hashes.setToolTip(f"Из них MD5 VirusShare: {md5:,}".replace(",", " "))
        self.lbl_rules.setToolTip(f"Файлов с правилами YARA: {rule_files}")
        self.lbl_updated.setText(time.strftime("Обновлено %d.%m.%Y %H:%M", time.localtime(updated))
                                 if updated else "Базы ещё не обновлялись")
        cards.tone(self.lbl_updated, "good" if updated else "warn")
