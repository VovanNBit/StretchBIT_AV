"""Инструменты: окна инструментов, запреты (ui/access), режим администратора для окон, отчёт
ресурсов. Часть главного окна: методы MainWindow (gui.py)."""

from PySide6.QtWidgets import QMessageBox

from autoruns.window import AutorunsWindow
from processmanager.window import ProcessWindow
from recovery.window import RecoveryWindow
from ui import access, settings as cfg
from ui.pages import run_feature as run_tool
from ui.registry import FEATURES, HANDLERS
import appinfo
from mainwindow.common import SCAN_PAGE


class ToolsMixin:
    """Атрибуты и сигналы — у MainWindow (gui.py)."""

    TAB_TOOLS = {0: "btnRestorePoint", 1: "btnSfcDism", 2: "btnSystemChecks"}
    TOOL_BUTTONS = {"link": "btnLinkCheck", "password": "btnPasswordLeak",
                    "drivers": "btnDrivers", "extensions": "btnExtensions", "vpn": "btnVpn"}

    def tool_blocked(self, button_id: str) -> bool:
        """Перед входом в запрещённый инструмент проверяем общий срок доступа."""
        if button_id == "btnMemoryDeep":
            from processmanager import memview
            if access.retained(memview._injection_window, button_id):
                return False
        windows = {
            "btnUsb": getattr(self, "usb_window", None),
            "btnAutoruns": getattr(self, "autoruns_window", None),
            "btnProcessManager": getattr(self, "proc_window", None),
            "btnFileAnalyzer": getattr(self, "scan_page", None),
            "btnUndoJournal": getattr(self, "journal_page", None),
            **{button: getattr(self, "tool_windows", {}).get(name)
               for name, button in self.TOOL_BUTTONS.items()},
            **{button: getattr(self, "recovery_window", None) for button in self.TAB_TOOLS.values()},
        }
        if access.retained(windows.get(button_id), button_id):
            return False
        if access.allowed(button_id):
            return False
        return not access.request(button_id, self if self.isVisible() else None)

    def _apply_recovery_access(self):
        self.recovery_window.set_allowed(*(
            access.allowed(button) or access.retained(self.recovery_window, button)
            for button in self.TAB_TOOLS.values()))

    def open_recovery_center(self):
        """Центр восстановления из трея: первая разрешённая вкладка, без действий."""
        for tab, button_id in self.TAB_TOOLS.items():
            if access.allowed(button_id):
                self.open_recovery(tab)
                return
        self.open_recovery(0)  # при запрете запрашиваем временный доступ

    def _open_elevated(self, name: str, tab: int = 0, action: str | None = None) -> bool:
        """Повысить только инструмент; главное окно и его пользователь не меняются."""
        from service import elevate
        if name == "recovery" and tab == 3:
            return False  # файловые ассоциации относятся к HKCU исходного пользователя
        if not elevate.wanted(name):
            return False
        allowed = []
        if name == "processes" and access.allowed("btnMemoryDeep"):
            allowed.append("memory")
        if name == "recovery":
            for capability, button in (("restore", "btnRestorePoint"), ("sfc", "btnSfcDism"),
                                       ("checks", "btnSystemChecks")):
                if access.allowed(button):
                    allowed.append(capability)
        try:
            if elevate.open_tool(name, tab, allowed=allowed, action=action):
                self.statusBar().showMessage("Инструмент открыт отдельным окном с правами "
                                             "администратора", 8000)
                return True
        except OSError as e:
            self.statusBar().showMessage(str(e), 8000)
            return False
        self.statusBar().showMessage("Инструмент открыт без повышения прав: часть сведений "
                                     "и действий может быть недоступна", 10000)
        return False

    def _restart_tool_as_admin(self, name: str, attribute: str) -> None:
        window = getattr(self, attribute)
        tab = window.tabs.currentIndex() if name == "recovery" and window is not None else 0
        if self._open_elevated(name, tab):
            if window is not None:
                window.close()
            setattr(self, attribute, None)

    def open_recovery(self, tab: int = 0, action: str | None = None):
        if tab in self.TAB_TOOLS and self.tool_blocked(self.TAB_TOOLS[tab]):
            return
        from service import toolclient
        if action == "create" and not toolclient.available() and \
                self._open_elevated("recovery", tab, action):
            return
        if self.recovery_window is None:
            self.recovery_window = RecoveryWindow()
            self.recovery_window.restart_requested.connect(
                lambda: self._restart_tool_as_admin("recovery", "recovery_window"))
            self.recovery_window.admin_action_requested.connect(
                lambda requested, target: self._open_elevated("recovery", target, requested))
            self._apply_recovery_access()
            self.apply_on_top(cfg.get("general/on_top"))
        self.recovery_window.show()
        if tab in self.TAB_TOOLS:
            access.opened(self.recovery_window, self.TAB_TOOLS[tab])
            self._apply_recovery_access()
        self.recovery_window.raise_()
        self.recovery_window.activateWindow()
        self.recovery_window.show_tab(tab)
        if action == "create":
            self.recovery_window.create_restore_point()  # сначала запрос подтверждения
        elif action == "check":
            self.recovery_window.run_system_check()

    def open_analyzer(self, path: str | None = None):
        """Файл или папка открываются на странице «Сканирование папки/файла»."""
        if self.tool_blocked("btnFileAnalyzer"):
            return
        self.shell.set_page_visible(SCAN_PAGE, True)
        self.show_main(SCAN_PAGE)
        access.opened(self.scan_page, "btnFileAnalyzer")
        if path:
            self.scan_page.scan(path)

    def apply_access(self):
        """Изменились запреты из дополнительных настроек (ui/access.py)."""
        self._apply_tool_access()
        # запрет выключения: то, что сейчас выключено, включается
        if access.protection_locked() and self.monitor is None:
            self.toggle_protection()
        if access.network_locked() and self.net_monitor is None:
            self.toggle_network()
        self._apply_off_locks()

    def _apply_tool_access(self):
        """Запреты инструментов: кнопки, страницы, пункты трея и вкладки (и при запуске)."""
        self.tools_page.apply_access()
        if self.proc_window is not None:
            self.proc_window.set_memory_allowed(access.allowed("btnMemoryDeep"))
        if self.recovery_window is not None:
            self._apply_recovery_access()
        if self.tray is not None:
            self.tray.apply_access(access.allowed)
            self.tray.set_exit_allowed(not cfg.get("general/block_exit") or access.temporary("exit"))
        scan_ok = access.allowed("btnFileAnalyzer") or access.retained(self.scan_page, "btnFileAnalyzer")
        self.shell.set_page_visible(SCAN_PAGE, scan_ok)
        for name, button_id in (("btnScanPath", "btnFileAnalyzer"),
                                ("btnOpenProcesses", "btnProcessManager"),
                                ("btnOpenJournal", "btnUndoJournal")):
            self.dashboard.set_button_visible(name, access.allowed(button_id))
        self.log_tabs.setTabVisible(self.log_tabs.indexOf(self.journal_page),
                                    access.allowed("btnUndoJournal") or
                                    access.retained(self.journal_page, "btnUndoJournal"))
        for window, button_id in ((self.usb_window, "btnUsb"),
                                  (self.autoruns_window, "btnAutoruns"),
                                  (self.proc_window, "btnProcessManager"),
                                  *((self.tool_windows.get(n), b)
                                    for n, b in self.TOOL_BUTTONS.items())):
            if window is not None and not access.allowed(button_id) and not access.retained(window, button_id):
                window.hide()

    def _apply_off_locks(self):
        """При запрете кнопки запрашивают доступ, пока администратор не подтвердил его."""
        for buttons, running, locked, scope in (
                ((self.protect_btn, self.dashboard.btn_protection), self.monitor is not None,
                 access.protection_locked(), "protection"),
                ((self.net_btn,), self.net_monitor is not None, access.network_locked(), "network")):
            blocked = running and locked and not access.temporary(scope)
            for button in buttons:
                button.setEnabled(True)
                button.setToolTip(access.OFF_LOCKED_TIP if blocked else "")

    def _off_blocked(self, what: str) -> None:
        QMessageBox.information(self if self.isVisible() else None, appinfo.SHORT_NAME,
                                f"Выключать {what} запрещено в дополнительных настройках.")

    def open_tool(self, name: str):
        if self.tool_blocked(self.TOOL_BUTTONS[name]):
            return
        if name == "vpn" and self.passive_other and "vpn" not in self.tool_windows:
            self.offer_activate()  # VPN другой версии и этой — общий kill switch
            return
        from toolbox import windows
        window = self.tool_windows.get(name)
        if window is None:
            # окна без владельца: не держатся поверх главного окна, его можно вывести вперёд
            if name == "link":
                window = windows.LinkCheckWindow()
                window.open_file.connect(self.open_analyzer)
            elif name == "password":
                window = windows.PasswordLeakWindow()
            elif name == "drivers":
                from toolbox.driverswindow import DriversWindow
                window = DriversWindow()
                window.admin_button.requested.connect(self._open_elevated)
                window.journal_changed.connect(self.journal_page.refresh)
                window.exclusions_changed.connect(self.exclusions_page.refresh)
            elif name == "extensions":
                from toolbox.extwindow import ExtensionsWindow
                window = ExtensionsWindow()
                window.window_ref = self  # открыть папку в сканере
                window.journal_changed.connect(self.journal_page.refresh)
            else:
                from vpn.window import VpnWindow
                window = VpnWindow()
            self.tool_windows[name] = window
            self.apply_on_top(cfg.get("general/on_top"))
        window.show()
        access.opened(window, self.TOOL_BUTTONS[name])
        window.raise_()
        window.activateWindow()

    def run_feature(self, button_id: str):
        """Запуск функции с кнопки «Инструменты» (из трея или со страницы)."""
        run_tool(self if self.isVisible() else None, self, FEATURES[button_id],
                 HANDLERS.get(button_id))

    def open_autoruns(self, journal: bool = False):
        if journal:  # журнал теперь отдельная страница главного меню
            if not self.tool_blocked("btnUndoJournal"):
                self.show_log()
            return
        if self.tool_blocked("btnAutoruns"):
            return
        if self.autoruns_window is None:
            self.autoruns_window = AutorunsWindow()
            self.autoruns_window.admin_button.requested.connect(self._open_elevated)
            self.autoruns_window.analyze_requested.connect(lambda path: self.open_analyzer(path))
            self.autoruns_window.quarantine_changed.connect(self.refresh_quarantine)
            self.autoruns_window.quarantine_changed.connect(self.refresh_dashboard)
            self.autoruns_window.journal_changed.connect(self.journal_page.refresh)
            self.autoruns_window.exclusions_changed.connect(self.exclusions_page.refresh)
            self.apply_on_top(cfg.get("general/on_top"))
        self.autoruns_window.show()
        access.opened(self.autoruns_window, "btnAutoruns")
        self.autoruns_window.raise_()
        self.autoruns_window.activateWindow()

    def open_process_manager(self):
        if self.tool_blocked("btnProcessManager"):
            return
        if self.proc_window is None:
            self.proc_window = ProcessWindow()
            self.proc_window.analyze_requested.connect(lambda path: self.open_analyzer(path))
            self.proc_window.restart_requested.connect(
                lambda: self._restart_tool_as_admin("processes", "proc_window"))
            self.proc_window.set_memory_allowed(access.allowed("btnMemoryDeep"))
            self.apply_on_top(cfg.get("general/on_top"))
        self.proc_window.show()
        access.opened(self.proc_window, "btnProcessManager")
        self.proc_window.raise_()
        self.proc_window.activateWindow()

    # ---------- отладка: отчёт о ресурсах и ложные срабатывания ----------
    def open_resource_report(self):
        from bench.reportwindow import ResourceReportWindow
        if getattr(self, "report_window", None) is None:
            self.report_window = ResourceReportWindow(self._bench_prepare, self._bench_restore)
        self.report_window.show()
        self.report_window.raise_()
        self.report_window.activateWindow()

    def _bench_prepare(self) -> tuple[bool, bool]:
        """На время замера включаются защита файлов и мониторинг сети."""
        state = (self.monitor is not None, self.net_monitor is not None)
        if self.monitor is None:
            self.toggle_protection()
        if self.net_monitor is None:
            self.toggle_network()
        return state

    def _bench_restore(self, state):
        if not state:
            return
        protection, network = state
        if not protection and self.monitor is not None:
            self.toggle_protection(force=True)
        if not network and self.net_monitor is not None:
            self.toggle_network(force=True)

    def open_false_positives(self, path: str | None = None):
        """Окно «Ложные срабатывания» — только в тестовой версии: в релизной не открывается
        ни из меню, ни из «Перейти к месту действия» журнала."""
        from diag import edition
        if not edition.is_test():
            return
        from analyzer.fpwindow import FalsePositiveWindow
        if getattr(self, "fp_window", None) is None:
            self.fp_window = FalsePositiveWindow()
            self.fp_window.journal_changed.connect(lambda: self.journal_page.refresh())
        self.fp_window.show()
        self.fp_window.raise_()
        self.fp_window.activateWindow()
        if path:
            self.fp_window.start(path, False)
