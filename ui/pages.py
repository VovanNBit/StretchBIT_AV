import time

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QProgressBar, QPushButton, QSizePolicy, QSpinBox, QTableWidget, QTableWidgetItem,
    QTabBar, QToolTip, QVBoxLayout, QWidget,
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

        if not appinfo.RELEASES_URL:
            child(self.ui, QPushButton, "btnCheckUpdates").hide()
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
        self._retry_timer = QTimer(self)
        self._retry_timer.setInterval(1000)
        self._retry_timer.timeout.connect(self._tick_retry)

    def _tick_retry(self):
        from ui.diagnostic_status import remaining
        left = remaining(self._retry_data)
        suffix = "Повтор через " + left if left != "00:00:00" else "Ожидается повтор"
        self.labels["databases"].setText(self._retry_text + suffix)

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
        offline = info.get("backend_offline", False)
        import feedstate
        self._retry_timer.stop()
        data = info.get("db_sources", {})
        pending = feedstate.pending(data)
        self.btn_update.setText("Докачать" if pending else "Обновить")
        self.btn_update.setEnabled(not updating and not offline)
        self.btn_update.setToolTip("Дождитесь подключения ядра" if offline else "")
        issues = info.get("db_issues")
        hint = "Не обновились: " + ", ".join(issues) if issues and not updating else ""
        self.labels["databases"].setToolTip(hint)
        self._label("lblFresh").setToolTip(hint)
        if not updating:
            label = "обновлены частично" if partial else "обновлены"
            if issues and not partial:
                label = "последнее обновление"
            self.labels["databases"].setText(
                time.strftime(f"{label} %d.%m.%Y %H:%M", time.localtime(updated)) if updated
                else "ещё не обновлялись")
        fresh = self._label("lblFresh")
        fresh.setText("" if updating else "Частично" if partial else "Ошибка" if issues
                      else "Требуют обновления" if stale else "Актуальны")
        cards.tone(fresh, "warn" if stale or partial or issues else "good")
        if offline:
            self.hero.set_state("Нет связи с ядром", "Обновление баз приостановлено. "
                                "Подключение повторится автоматически.", "warn", "warning")
            if info.get("remote_monitor"):
                self.labels["protection"].setText("Нет данных")
                cards.tone(self.labels["protection"], "warn")
            self.labels["databases"].setText("Ожидание подключения ядра")
            fresh.setText("")
        elif pending and not updating:
            vs = data["feeds"].get("virusshare", {})
            detail = f"Не обновились источники · {len(pending)}. "
            if "virusshare" in pending and vs.get("total"):
                detail += f"VirusShare · {vs['items']}/{vs['total']}. "
            fresh.setText("Частично" if partial else "Ошибка")
            self._retry_text, self._retry_data = detail, data
            self._tick_retry()
            self._retry_timer.start()
            if info["protection"]:
                self.hero.set_state("Базы требуют обновления", "Некоторые источники недоступны. "
                                    "Сохранённые данные используются до докачки.", "warn", "warning")
            else:
                self.hero.set_state("Защита выключена", "Файловая защита отключена.", "bad", "warning")
        elif not info["protection"]:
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

    def __init__(self):
        super().__init__()
        ui = self.ui
        self.chk_autostart = child(ui, QCheckBox, "chkAutostart")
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
        self.group_scan.setVisible(False)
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
        ecore_text = ("Проверка оставит производительные ядра другим программам, "
                      "но может занять больше времени.")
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
        self.tabs = QTabBar()
        self.tabs.setExpanding(False)
        ui.layout().insertWidget(1, self.tabs)
        self.card_login = child(ui, QFrame, "cardLogin")
        self.diagnostics_panel = child(ui, QWidget, "diagnosticsPanel")
        self.sections = (self.general_panel, self.admin_panel, child(ui, QWidget, "scanPanel"),
                         child(ui, QWidget, "locksPanel"), self.diagnostics_panel)
        for panel, title in zip(self.sections, ("Общие", "Запуск и доступ", "Проверка",
                                                "Ограничения", "Диагностика"), strict=True):
            self.tabs.addTab(title)
            panel.layout().setContentsMargins(0, 0, 0, 0)
        self.tabs.currentChanged.connect(self._show_section)
        for group in (self.group_startup, self.group_schedule, self.group_scan, self.group_locks):
            group.setProperty("section", True)
            group.layout().setSpacing(7)
            group.layout().setContentsMargins(16, 12, 16, 12)
        import sys
        import deployment
        if getattr(sys, "frozen", False) and deployment.ready() and not deployment.installed_with_service():
            self.archive_remove = QPushButton("Удалить StretchBIT…")
            self.archive_remove.clicked.connect(self._remove_archive)
            self.general_panel.layout().addWidget(self.archive_remove, 0, Qt.AlignmentFlag.AlignRight)
        self.group_startup.layout().addStretch()
        self.cmb_scan_mode.setMinimumHeight(36)
        self._theme_timer = QTimer(self)
        self._theme_timer.setSingleShot(True)
        self._theme_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._theme_timer.setInterval(1000)
        self._theme_timer.timeout.connect(self._apply_theme)
        self.theme_picker = ThemePicker(self.cmb_theme, self._label("badgeTheme"))
        child(ui, QFrame, "cardWindow").layout().insertWidget(1, self.theme_picker)
        self._picture("iconLock", "lock")
        self.btn_advanced = self._button("btnAdvanced", "shield", True)
        self.btn_advanced.clicked.connect(self.open_admin)
        self._more_scan = child(ui, QWidget, "moreScan")
        self._more_scan.layout().setContentsMargins(0, 0, 0, 0)
        for label in (self.lbl_scan_mode, self.lbl_ecores):
            label.setProperty("role", "hint")
        names = {"lock/protection": "Выключение защиты", "lock/network": "Выключение мониторинга сети"}
        for key, box in self.locks.items():
            original = box.text()
            box.setToolTip(original)
            box.setText(names.get(key, original.removeprefix("Запретить инструмент «").removesuffix("»")))
            box.toggled.connect(self._lock_count)
        self.chk_ecores.setText("Использовать только энергоэффективные ядра")
        self.lbl_schedule_next.setProperty("role", "hint")
        self.cmb_schedule_period.currentTextChanged.connect(self._update_period)
        self.chk_schedule.toggled.connect(self._update_period)
        self._build_support_group()
        self._all = (self.chk_autostart, self.chk_launcher, self.chk_block_exit,
                     self.chk_on_top, self.cmb_theme, self.spn_threshold,
                     self.spn_workers, self.spn_interval,
                     self.cmb_scan_mode, self.chk_ecores,
                     self.chk_amsi,
                     self.chk_pslog, self.chk_pslog_all, self.chk_memwatch,
                     self.chk_schedule, self.cmb_schedule_kind, self.cmb_schedule_period,
                     self.time_schedule, *self.locks.values())
        self.load_values()
        from ui.widgets import guard_wheel
        guard_wheel(ui)  # колесо над полем прокручивает страницу, значение — после щелчка

        self.chk_autostart.toggled.connect(self._on_autostart)
        self.chk_block_exit.toggled.connect(lambda v: self._save("general/block_exit", v))
        self.chk_on_top.toggled.connect(lambda v: self._save("general/on_top", v))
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
        self.cmb_theme.currentIndexChanged.connect(self._schedule_theme)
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

    def _lock_count(self):
        total = sum(box.isChecked() for box in self.locks.values())
        self._label("badgeLocks").setText(f"Включено: {total}")

    def _update_period(self):
        self._label("badgeSchedule").setText(
            self.cmb_schedule_period.currentText() if self.chk_schedule.isChecked() else "Выключена")

    def add_admin_group(self, group: QWidget) -> None:
        """Кнопки пароля используют обработчики DebugPage и в обычной редакции."""
        group.layout().setContentsMargins(0, 0, 0, 0)
        panel, layout, _ = cards.card("Пароль программы")
        layout.addWidget(group)
        self.admin_panel.layout().insertWidget(0, panel)
        for btn in group.findChildren(QPushButton):
            btn.setMinimumHeight(34)

    @staticmethod
    def _open_logs():
        import os
        import datadirs
        try:
            datadirs.LOGS.mkdir(parents=True, exist_ok=True)
            os.startfile(str(datadirs.LOGS))
        except OSError as error:
            QMessageBox.warning(None, "Журналы", f"Не удалось открыть папку журналов. {error}")

    def _build_support_group(self) -> None:
        from diag import support
        self.btn_open_logs = QPushButton("Открыть папку журналов")
        self.btn_open_logs.setMinimumHeight(34)
        self.btn_open_logs.clicked.connect(self._open_logs)
        if not support.SENDING_AVAILABLE:
            self.group_support, layout, _ = cards.card("Сведения для разработчика", "ZIP")
            layout.addWidget(cards.label(
                "Сохраните минимальную сводку или расширенный архив с журналами. "
                "Файл останется на компьютере. Перед передачей проверьте его содержимое.", "hint", True))
            self.btn_collect = QPushButton("Собрать сведения о программе")
            self.btn_collect.setMinimumHeight(34)
            self.btn_collect.clicked.connect(self._collect_report)
            layout.addWidget(self.btn_collect, 0, Qt.AlignmentFlag.AlignLeft)
            layout.addWidget(self.btn_open_logs, 0, Qt.AlignmentFlag.AlignLeft)
            self.diagnostics_panel.layout().addWidget(self.group_support)
            return
        self.group_support, layout, _ = cards.card("Дополнительная диагностика")
        hint = cards.label(
            f"Новые события отправляются в фоне на {appinfo.REPORTS_HOST}. "
            "После отключения категории её очередь удаляется. Для отчёта о сбое нужно отдельное подтверждение.",
            "hint", True)
        layout.addWidget(hint)
        self.chk_support_essential = QCheckBox("Автоматически отправлять сводки ошибок")
        self.chk_support_extra = QCheckBox("Автоматически отправлять дополнительные технические сводки")
        self.chk_support_vpn = QCheckBox("Включить отдельную диагностику VPN")
        for box, kind, details in (
            (self.chk_support_essential, "essential", support.ESSENTIAL_DETAILS),
            (self.chk_support_extra, "extra", support.EXTRA_DETAILS),
            (self.chk_support_vpn, "vpn", support.VPN_DETAILS),
        ):
            row = QHBoxLayout()
            row.addWidget(box)
            row.addStretch()
            more = QPushButton("Состав данных")
            more.setProperty("link", True)
            more.setAccessibleName("Состав данных — " + box.text())
            more.clicked.connect(lambda _, text=details: QMessageBox.information(
                self, "Дополнительная диагностика", text))
            row.addWidget(more)
            layout.addLayout(row)
            box.clicked.connect(lambda checked, k=kind: self._support_toggle(checked, k))
        layout.addWidget(self.btn_open_logs, 0, Qt.AlignmentFlag.AlignLeft)
        self.diagnostics_panel.layout().addWidget(self.group_support)

    def _collect_report(self):
        from ui import access, diagnostic_report
        if self._admin and access.temporary("settings"):
            diagnostic_report.save_local(self, lambda: self._admin and access.temporary("settings"))

    def _load_support(self):
        if hasattr(self, "btn_collect"):
            return
        from diag import support
        enabled = self._admin and support.SENDING_AVAILABLE
        from diag import consent
        scopes = support.optional_scopes() if enabled and cfg.get("support/revision") == consent.revision() else {}
        self.chk_support_essential.setEnabled(enabled)
        self.chk_support_essential.setChecked(enabled and bool(cfg.get("privacy/essential_since"))
                                              and not cfg.get("privacy/essential_disabled"))
        extra = "extra" in scopes
        self.chk_support_extra.setEnabled(enabled)
        self.chk_support_extra.setChecked(extra)
        self.chk_support_vpn.setEnabled(extra)
        self.chk_support_vpn.setChecked("vpn" in scopes)

    def _support_toggle(self, checked: bool, kind: str = "extra") -> None:
        from diag import support
        from ui import access
        try:
            if not self._admin or not support.SENDING_AVAILABLE or not access.temporary("settings"):
                return
            if checked:
                details = {"essential": support.ESSENTIAL_DETAILS, "extra": support.EXTRA_DETAILS,
                           "vpn": support.VPN_DETAILS}[kind]
                if QMessageBox.question(
                        self, "Согласие на автоматическую диагностику",
                        f"Адрес приёма: {support.REPORTS_URL}\n\n{details}",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                    return
                if not self._admin or not support.SENDING_AVAILABLE or not access.temporary("settings"):
                    return
                if kind == "vpn" and not cfg.get("support/extra"):
                    return
            from diag import consent, delivery
            since = int(time.time()) + 1
            if kind == "essential":
                cfg.set_("privacy/essential_since", since if checked else 0)
                cfg.set_("privacy/essential_disabled", not checked)
                cfg.store().sync()
            else:
                cfg.set_diagnostics(kind, checked, consent.revision(), since)
            delivery.changed()
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Дополнительная диагностика", f"Не удалось сохранить выбор. {error}")
        finally:
            self._load_support()

    def open_admin(self):
        from ui import access
        if self._admin and access.temporary("settings"):
            self.tabs.setCurrentIndex(1)
        else:
            self.advanced_requested.emit()

    def _show_section(self, index: int):
        if not self._admin and index != 0:
            self.tabs.setCurrentIndex(0)
            return
        for i, panel in enumerate(self.sections):
            panel.setVisible(i == index)

    def set_debug(self, on: bool) -> None:
        self._admin = on
        if not on:
            self.tabs.setCurrentIndex(0)
        for i in range(1, self.tabs.count()):
            self.tabs.setTabVisible(i, on)
            self.sections[i].setEnabled(on)
        for group in (self.group_startup, self.group_schedule, self.group_scan,
                      self.group_locks, self.group_support):
            group.setVisible(on)
        self.tabs.setVisible(on)
        self._label("badgeAccess").setVisible(on)
        self.card_login.setVisible(not on)
        self._load_support()
        if on:
            self.tabs.setCurrentIndex(1)
        self._show_section(self.tabs.currentIndex())

    def _schedule_theme(self, index: int):
        # Выбор на карточке виден сразу. Сохраняем и применяем только последний.
        if index < 0 or THEMES[index] == cfg.get("general/theme"):
            self._theme_timer.stop()
        else:
            self._theme_timer.start()

    def _apply_theme(self):
        index = self.cmb_theme.currentIndex()
        if index >= 0 and THEMES[index] != cfg.get("general/theme"):
            self._save("general/theme", THEMES[index])

    def load_values(self) -> None:
        self._theme_timer.stop()
        for widget in self._all:
            widget.blockSignals(True)
        self.chk_autostart.setChecked(cfg.autostart_gui_enabled())
        self.chk_block_exit.setChecked(cfg.get("general/block_exit"))
        self.chk_on_top.setChecked(cfg.get("general/on_top"))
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
        self._load_support()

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

    def _remove_archive(self):
        import subprocess
        import sys
        try:
            subprocess.Popen([sys.executable, "--archive-remove"], close_fds=True)
        except OSError as error:
            QMessageBox.warning(self, "Удаление StretchBIT", str(error))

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
        repo_button = self._button("btnRepo", "open")
        if appinfo.REPO_URL:
            repo_button.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(appinfo.REPO_URL)))
        else:
            repo_button.hide()
        self.support = self._button("btnSupport")
        self.support.setVisible(bool(appinfo.SUPPORT_URL or appinfo.PUBLISHER))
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
        from html import escape
        if not appinfo.THESIS:
            self._label("titlecardWork").setText("Об этой сборке")
        self._label("hintThesis").setTextFormat(Qt.TextFormat.PlainText)
        self._label("hintThesis").setText(appinfo.THESIS.rstrip(".") + "." if appinfo.THESIS else "")
        self._label("hintThesis").setVisible(bool(appinfo.THESIS))
        author = f"<b>Автор исходного кода:</b> {appinfo.AUTHOR}"
        if appinfo.PUBLISHER and appinfo.PUBLISHER != appinfo.AUTHOR:
            author += f"<br><b>Издатель:</b> {escape(appinfo.PUBLISHER)}"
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
        self.feed_hint = self._label("hintUpdate")
        self.feed_hint.setWordWrap(True)
        self.feed_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.feed_schedule = self.feed_hint.text()
        from ui.diagnostic_status import DiagnosticStatus
        self.diagnostic = DiagnosticStatus(window)
        child(self.ui, QFrame, "cardDatabases").layout().addWidget(self.diagnostic)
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
                updated: float = 0, md5: int = 0, *, issues=(), updating=False, partial=False) -> None:
        for label, number in ((self.lbl_hashes, hashes), (self.lbl_rules, rules), (self.lbl_c2, c2)):
            label.setText(f"{number:,}".replace(",", " "))
        self._label("hintHashes").setText("Хэшей файлов")
        self.lbl_hashes.setToolTip(f"Из них MD5 VirusShare: {md5:,}".replace(",", " "))
        self.lbl_rules.setToolTip(f"Файлов с правилами YARA: {rule_files}")
        label = "Частично" if partial else "Последнее обновление" if issues else "Обновлено"
        stamp = time.strftime(f"{label} %d.%m.%Y %H:%M", time.localtime(updated)) if updated else ""
        self.lbl_updated.setText("Обновление…" if updating else stamp or "Базы ещё не обновлялись")
        if updating:
            self.feed_hint.setText("После обновления счётчики будут пересчитаны.")
        elif issues:
            self.feed_hint.setText("Не обновились: " + ", ".join(issues) + ". Повторить можно на главной.")
        else:
            self.feed_hint.setText(self.feed_schedule)
        cards.tone(self.lbl_updated, "good" if updated and not (issues or partial or updating) else "warn")
