"""Сеть: мониторинг сети, оповещения и блокировки, VPN при запуске. Часть главного окна: методы
MainWindow (gui.py)."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox, QHBoxLayout, QHeaderView,
    QMenu,
    QMessageBox,
    QTabWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from networkmonitor.connections import LEVEL_TEXT, terminate_process
from networkmonitor.netmon import NetworkMonitor
from recovery import activity
from ui import access, cards, settings as cfg
from ui.widgets import make_table
from mainwindow.common import NETFEEDS_DIR, RULES_DIR, SIGNATURES


class NetworkMixin:
    """Атрибуты и сигналы — у MainWindow (gui.py)."""

    NET_COLUMNS = [("Время", 70), ("Уровень", 100), ("Процесс", 130), ("PID", 60),
                   ("Адрес", 160), ("Правило", 80), ("Подробности", 420)]

    def _build_network_tab(self) -> QWidget:
        tab = QWidget()
        layout = cards.layout(tab, "Сеть")
        self.net_btn = cards.button("Включить мониторинг")
        self.net_btn.clicked.connect(self.toggle_network)
        self.net_banner = cards.Banner(self.net_btn)
        self.net_status = self.net_banner.detail
        layout.addWidget(self.net_banner)
        self._net_sub = {}
        self._net_counts = {"DNS": 0, "TLS": 0}
        self._net_metrics = {}
        sources = QHBoxLayout()
        sources.setSpacing(14)
        for key, title, caption, picture in (("DNS", "DNS-запросы", "Запросов за сеанс", "pulse"),
                                              ("TLS", "Соединения TLS", "Соединений за сеанс", "lock")):
            badge = cards.label("", "badge")
            frame, box, _ = cards.card(title, badge)
            hint = cards.label("", "hint", True)
            box.addWidget(hint)
            row = QHBoxLayout()
            row.addWidget(cards.glyph(picture, 18))
            row.addWidget(cards.label(caption, "body"))
            row.addStretch()
            total = cards.label("0", "number")
            row.addWidget(total)
            box.addLayout(row)
            self._net_metrics[key] = badge, hint, total
            sources.addWidget(frame, 1)
        layout.addLayout(sources)
        self._network_state("Мониторинг сети выключен", "Включите мониторинг для наблюдения за подключениями.",
                            "warn")
        self.net_count = cards.label("Оповещений: 0", "badge")
        frame, box, _ = cards.card("Сетевая активность", self.net_count)
        layout.addWidget(frame, 1)
        alerts = QWidget()
        area = QVBoxLayout(alerts)
        area.setContentsMargins(0, 12, 0, 0)
        area.setSpacing(12)
        row = QHBoxLayout()
        self.net_search = cards.search("Поиск по процессу, адресу или правилу")
        self.net_level = QComboBox()
        self.net_level.addItem("Все уровни", "")
        for level in ("warning", "critical"):
            self.net_level.addItem(LEVEL_TEXT[level], level)
        self.net_search.textChanged.connect(self._filter_alerts)
        self.net_level.currentIndexChanged.connect(self._filter_alerts)
        clear_btn = cards.button("Очистить список")
        clear_btn.clicked.connect(self.clear_net_alerts)
        row.addWidget(self.net_search, 1)
        row.addWidget(self.net_level)
        row.addWidget(clear_btn)
        area.addLayout(row)
        self.net_table = make_table(self.NET_COLUMNS)
        metrics = self.net_table.fontMetrics()
        for col, sample in ((0, "00:00:00"), (1, max(LEVEL_TEXT.values(), key=metrics.horizontalAdvance))):
            self.net_table.setColumnWidth(col, max(self.NET_COLUMNS[col][1], metrics.horizontalAdvance(sample) + 24))
        header = self.net_table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.net_table.setMinimumHeight(155)
        self.net_table.setAlternatingRowColors(True)
        self.net_table.setShowGrid(False)
        self.net_table.verticalHeader().setDefaultSectionSize(43)
        self.net_table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.net_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.net_table.customContextMenuRequested.connect(self._net_alert_menu)
        self.net_table.itemSelectionChanged.connect(self._alert_selection)
        area.addWidget(self.net_table, 1)
        footer = QHBoxLayout()
        self.net_hint = cards.label("", "hint", True)
        self.kill_btn = cards.button("Завершить процесс")
        self.kill_btn.clicked.connect(self.kill_selected_process)
        footer.addWidget(self.net_hint, 1)
        footer.addWidget(self.kill_btn)
        area.addLayout(footer)
        self._alert_selection()

        from networkmonitor.panels import BeaconPanel, BlockPanel, DnsPanel, TlsPanel, NetBridgeSignals
        self.net_tabs = QTabWidget()
        self.net_tabs.addTab(alerts, "Оповещения")
        self.dns_panel = DnsPanel(lambda domain: self.net_monitor.addresses_of(domain)
                                  if self.net_monitor else [])
        self.tls_panel = TlsPanel()
        self.beacon_panel = BeaconPanel()
        self.block_panel = BlockPanel()
        for panel in (self.dns_panel, self.tls_panel):
            panel.blocked.connect(self.block_panel.refresh)
        self.net_tabs.addTab(self.dns_panel, "DNS-запросы")
        self.net_tabs.addTab(self.tls_panel, "TLS (SNI, JA3)")
        self.net_tabs.addTab(self.beacon_panel, "Маячки")
        self.net_tabs.addTab(self.block_panel, "Блокировки")
        self.net_tabs.currentChanged.connect(self._on_net_tab_changed)
        self._net_block_bridge = NetBridgeSignals()
        self._net_block_bridge.done.connect(self._on_net_blocked)
        box.addWidget(self.net_tabs, 1)
        return tab

    def _network_state(self, title, details, state):
        self.net_banner.set_state(title, details, state, "globe")
        for key, (badge, hint, _) in self._net_metrics.items():
            status = self._net_sub.get(key, "")
            badge.setText("ETW" if key == "DNS" and "видны через ETW" in status else
                          "Кэш DNS" if "читается кэш" in status else
                          "WinDivert" if key == "TLS" and "WinDivert," in status else key)
            hint.setText(status.removeprefix(key + ": ") or
                         ("Какие домены запрашивают программы на компьютере." if key == "DNS"
                          else "Имена сайтов из SNI и отпечатки подключений JA3."))

    def _count_network_event(self, key):
        self._net_counts[key] += 1
        self._net_metrics[key][2].setText(f"{self._net_counts[key]:,}".replace(",", " "))

    def _alert_selection(self):
        row = self.net_table.currentRow()
        alert = (self.net_alerts[row] if 0 <= row < len(self.net_alerts) and not self.net_table.isRowHidden(row)
                 and self.net_table.selectionModel().isRowSelected(row) else None)
        self.kill_btn.setEnabled(bool(alert and alert.pid))
        self.net_hint.setText((f"Выбран {alert.name} · PID {alert.pid}. " if alert else "")
                              + "Дополнительные действия доступны по правому клику.")

    def _filter_alerts(self):
        query, level = self.net_search.text().strip().casefold(), self.net_level.currentData()
        shown = 0
        for row, alert in enumerate(self.net_alerts):
            match = (not level or level == alert.level) and (
                not query or query in f"{alert.name} {alert.pid} {alert.remote} {alert.rule} {alert.detail}".casefold())
            self.net_table.setRowHidden(row, not match)
            shown += match
        if self.net_table.currentRow() >= 0 and self.net_table.isRowHidden(self.net_table.currentRow()):
            self.net_table.setCurrentCell(-1, -1)
        total = len(self.net_alerts)
        self.net_count.setText(f"Оповещений: {total}" if shown == total else f"Показано {shown} из {total}")
        self._alert_selection()

    def _on_net_tab_changed(self, index: int):
        if self.net_tabs.widget(index) is self.block_panel:
            self.block_panel.refresh()

    def _net_alert_menu(self, pos):
        row = self.net_table.rowAt(pos.y())
        if row < 0 or row >= len(self.net_alerts):
            return
        self.net_table.selectRow(row)
        alert = self.net_alerts[row]
        host = alert.remote.rsplit(":", 1)[0] if alert.remote.count(":") == 1 else alert.remote
        ips = [host] if host.replace(".", "").isdigit() or ":" in host else (
            self.net_monitor.addresses_of(host) if self.net_monitor else [])
        menu = QMenu(self)
        shown = f" ({', '.join(ips[:3])})" if ips else ""
        a_ip = menu.addAction("Заблокировать адрес брандмауэром" + shown)
        a_ip.setEnabled(bool(ips))
        a_exe = menu.addAction("Запретить программе выход в сеть")
        a_exe.setEnabled(bool(alert.exe))
        a_kill = menu.addAction("Завершить процесс")
        a_story = menu.addAction("Что делал процесс (кто запустил, что создал, куда подключался)")
        a_story.setEnabled(bool(alert.pid))
        a_scan = menu.addAction("Открыть файл программы в сканере")
        a_scan.setEnabled(bool(alert.exe))
        menu.addSeparator()
        a_skip = menu.addAction("Не оповещать об этой программе (исключение)")
        a_skip.setEnabled(bool(alert.exe) and self.net_monitor is not None)
        chosen = menu.exec(self.net_table.viewport().mapToGlobal(pos))
        if chosen is a_skip:
            self._exclude_net_program(alert)
            return
        from networkmonitor.panels import run_block
        if chosen is a_ip:
            run_block(self, self._net_block_bridge, ips, [])
        elif chosen is a_exe:
            run_block(self, self._net_block_bridge, [], [alert.exe])
        elif chosen is a_kill:
            self.kill_selected_process()
        elif chosen is a_story:
            from processmanager import story
            story.show(self, alert.pid)
        elif chosen is a_scan:
            self.open_analyzer(alert.exe)

    def _exclude_net_program(self, alert):
        """Исключение сетевых оповещений программы по издателю или SHA-256."""
        from diag import edition
        from scanner import exclusions
        key = self.net_monitor.program_key(alert.exe)
        if not key:
            # частый случай — установщик из временной папки: отработал и удалился
            QMessageBox.information(
                self, "Сеть",
                f"Файла программы уже нет:\n{alert.exe or alert.name}\n\nИсключение "
                "делается по подписи или SHA-256 файла, а без файла их не узнать. Так бывает "
                "с установщиками и временными программами — они удаляются после работы.")
            return
        how = ("по издателю подписи" if "|pub:" in key
               else "по SHA-256: после обновления файла оповещения вернутся")
        where = ("\n\nИсключение попадёт в будущие сборки обеих редакций."
                 if edition.edits_project() else "\n\nИсключение сохранится только в этом профиле.")
        answer = QMessageBox.question(
            self, "Мониторинг сети",
            f"Не оповещать о сетевой активности {alert.name}?\n\n{alert.exe}\n\n"
            f"Исключение {how}. Если файл программы распознан как угроза, оповещения "
            f"будут всё равно. Убрать — «Журнал» → «Исключения».{where}")
        if answer != QMessageBox.StandardButton.Yes:
            return
        exclusions.add("network", key, alert.name, alert.exe)
        activity.record("net_alert", f"Программа исключена из мониторинга сети: {alert.name}",
                        exe=alert.exe)
        self.exclusions_page.refresh()
        self.statusBar().showMessage(f"{alert.name}: оповещений сети больше не будет", 5000)

    def _on_net_blocked(self, text: str, ok: bool):
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Блокировка", text)
        if ok:
            self.block_panel.refresh()
            self.journal_page.refresh()

    def toggle_network(self, force: bool = False):
        """force: выключить и при запрете (возврат состояния после замера ресурсов)."""
        if getattr(self, "_service_handoff", False):
            return
        if self.net_monitor is None and self.passive_other:
            self.offer_activate()  # mainwindow/protection.py
            return
        if self.net_monitor is not None:
            if access.network_locked() and not force and not access.request("network", self):
                return
            self.net_btn.setEnabled(False)
            self.net_monitor.stop()
            self._net_stopped()
            return
        monitor = NetworkMonitor(
            sig_dir=SIGNATURES.parent, rules_dir=RULES_DIR, netfeeds_dir=NETFEEDS_DIR,
            on_event=lambda kind, payload: self.net_bridge.event.emit(kind, (monitor, payload)),
        )
        self.net_monitor = monitor
        self.net_monitor.start()
        self.net_btn.setText("Выключить мониторинг")
        self._network_state("Запуск мониторинга сети", "Загружаю базы…", "info")
        self._apply_off_locks()
        self.refresh_dashboard()

    def _net_stopped(self):
        self.net_monitor = None
        self.net_btn.setEnabled(True)
        self.net_btn.setText("Включить мониторинг")
        self._net_sub.clear()
        self._network_state("Мониторинг сети выключен", "Наблюдение за подключениями остановлено.", "warn")
        self._apply_off_locks()
        self.refresh_dashboard()

    def on_net_event(self, kind: str, payload):
        if isinstance(payload, tuple) and len(payload) == 2:
            source, payload = payload
            if source is not self.net_monitor or getattr(self, "_service_handoff", False):
                return
        if kind == "status":
            running = payload.startswith("Мониторинг сети включён")
            self._network_state("Мониторинг сети включён" if running else "Мониторинг сети",
                                payload.removeprefix("Мониторинг сети включён. "), "good" if running else "info")
        elif kind == "error":
            self._network_state("Ошибка мониторинга сети", payload, "bad")
        elif kind == "stopped":
            self._net_stopped()
        elif kind == "alert":
            self._add_net_alert(payload)
        elif kind == "substatus":
            self._net_sub[payload.split(":", 1)[0]] = payload
            self._network_state(self.net_banner.title.text(), self.net_status.text(),
                                self.net_banner.property("banner"))
        elif kind == "dns":
            self.dns_panel.add(payload)
            self._count_network_event("DNS")
        elif kind == "tls":
            self.tls_panel.add(payload)
            self._count_network_event("TLS")
        elif kind == "beacon":
            self.beacon_panel.add(payload)

    def _add_net_alert(self, a):
        activity.record("net_alert", f"{a.name} (PID {a.pid}) → {a.remote}: {a.rule}",
                        detail=a.detail, exe=a.exe)
        row = self.net_table.rowCount()
        self.net_table.insertRow(row)
        values = [a.time, LEVEL_TEXT.get(a.level, a.level), a.name, str(a.pid),
                  a.remote, a.rule, a.detail]
        color = QColor("#e35b55" if a.level == "critical" else "#db9328")
        for col, text in enumerate(values):
            item = QTableWidgetItem(text)
            if col == 1:
                item.setForeground(QBrush(color))
            self.net_table.setItem(row, col, item)
        self.net_alerts.append(a)
        if len(self.net_alerts) > 500:  # таблица и список обрезаются синхронно
            self.net_alerts.pop(0)
            self.net_table.removeRow(0)
        if self.net_search.text() or self.net_level.currentData():
            self._filter_alerts()
        else:
            self.net_count.setText(f"Оповещений: {len(self.net_alerts)}")
        self.net_table.scrollToBottom()
        self.statusBar().showMessage(f"[Сеть] {a.name}: {a.detail}")

    def kill_selected_process(self):
        row = self.net_table.currentRow()
        if (row < 0 or row >= len(self.net_alerts) or self.net_table.isRowHidden(row)
                or not self.net_table.selectionModel().isRowSelected(row)):
            QMessageBox.information(self, "Сеть", "Сначала выберите строку в списке")
            return
        alert = self.net_alerts[row]
        answer = QMessageBox.question(
            self, "Завершить процесс",
            f"Завершить {alert.name} (PID {alert.pid})?\n\n{alert.exe or 'путь неизвестен'}\n\n"
            "Несохранённые данные программы будут потеряны.")
        if answer == QMessageBox.StandardButton.Yes:
            message = terminate_process(alert)
            self.statusBar().showMessage(message)
            QMessageBox.information(self, "Сеть", message)

    def clear_net_alerts(self):
        self.net_table.setRowCount(0)
        self.net_alerts.clear()
        self._filter_alerts()

    def start_vpn_on_launch(self):
        """Прокси, оставшийся после сбоя, возвращается; VPN подключается, если включено
        «Подключать VPN при запуске программы» (vpn/autostart) и инструмент разрешён."""
        from vpn import dnsguard, killswitch, procguard, xray
        # ядра VPN от прошлого запуска (программу сняли в диспетчере задач до привязки к
        # заданию Windows): туннель и порты заняты, а управлять ими нечем
        orphans = procguard.kill_orphans()
        if orphans:
            text = "Завершены ядра VPN, оставшиеся от прошлого запуска: " + ", ".join(orphans)
            self.add_event(text, "info")
            activity.record("vpn", text)
        if xray.recover_proxy():
            self.add_event("Системный прокси возвращён (VPN был отключён аварийно)", "info")
        # программа закрылась с подключённым VPN или упала: интернет не должен остаться
        # перекрытым, DNS — подменённым
        if killswitch.recover():
            self.add_event("Kill switch снят: VPN был отключён аварийно", "info")
            activity.record("vpn", "Kill switch снят при запуске (VPN был отключён аварийно)")
        if dnsguard.recover():
            self.add_event("DNS адаптеров возвращён (VPN был отключён аварийно)", "info")
        if not cfg.get("vpn/autostart") or not access.allowed("btnVpn"):
            return
        from vpn.window import VpnWindow
        window = self.tool_windows.get("vpn")
        if window is None:
            window = VpnWindow()  # без владельца: не держится поверх главного окна
            self.tool_windows["vpn"] = window
            self.apply_on_top(cfg.get("general/on_top"))
        if window.autoconnect():
            activity.record("vpn", "VPN подключается вместе с программой")
