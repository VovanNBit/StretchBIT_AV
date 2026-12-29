"""Горячий переход GUI на проверенное ядро. Ни одного runas/stop службы или VPN."""
import threading

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication

from service.handoff import Drain, busy_reason


class ServiceLink(QObject):
    probed = Signal(object)
    drained = Signal(object)

    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.pending = False
        self.client = None
        self.drain = None
        self.snapshot = {}
        self.disabled = []
        self.progress = None
        self.probed.connect(self._on_probe)
        self.drained.connect(self._on_drain)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.probe)
        self.timer.start(5000)

    def probe(self):
        window = self.window
        if self.pending or window._quitting or window.service is not None or window.passive_other:
            return
        if self.drain is not None:
            self._drain()
            return
        from diag import core_status
        reason = busy_reason(window)
        core_status.deferred(reason)
        if reason:
            return
        self.pending = True
        def job():
            from service.client import connect
            try:
                client = connect()
            except Exception:  # noqa: BLE001 — ошибка проверки не даёт менять действующие адаптеры
                from diag.log import swallowed
                swallowed("горячее подключение: поиск ядра")
                client = None
            if window._quitting:
                if client is not None:
                    client.close()
                return
            self.probed.emit(client)
        threading.Thread(target=job, daemon=True, name="backend-probe").start()

    def _on_probe(self, client):
        self.pending = False
        window = self.window
        if client is None:
            return
        reason = busy_reason(window)
        if window._quitting or window.service is not None or window.passive_other or reason:
            client.close()
            if reason:
                from diag import core_status
                core_status.deferred(reason)
                window.statusBar().showMessage("Ядро найдено; переход отложен: " + reason, 6000)
            return
        self.client = client
        self.snapshot = {"protection": window.monitor is not None, "network": window.net_monitor is not None,
                         "folders": [window.watch_list.item(i).text() for i in range(window.watch_list.count())]}
        window._service_handoff = True
        # Qt-объекты трогаем только здесь, в главном потоке; остановка/ожидание — в worker.
        self.disabled = [(widget, widget.isEnabled()) for widget in QApplication.topLevelWidgets()
                         if widget.isEnabled()]
        for widget, _enabled in self.disabled:
            widget.setEnabled(False)
        from PySide6.QtWidgets import QProgressDialog
        self.progress = QProgressDialog("Ожидание остановки локальных защит перед подключением ядра…",
                                        "Выйти из программы", 0, 0)
        self.progress.setWindowTitle("Подключение фонового ядра")
        self.progress.setAutoClose(False)
        self.progress.setAttribute(Qt.WidgetAttribute.WA_QuitOnClose, False)
        # QProgressDialog при отмене скрывается. Дождаться завершения closeEvent
        # до запроса разрешения, чтобы при отказе можно было вернуть диалог.
        self.progress.canceled.connect(self._request_exit, Qt.ConnectionType.QueuedConnection)
        self.progress.show()
        objects = [window.monitor, window.net_monitor, window.decoy_watcher, window.launch_guard,
                   window.stealer_guard, window.amsi_server, window.pslog_watch, window.memwatch]
        self.drain = Drain(objects, [getattr(window, "_stealer_start_thread", None)])
        window.statusBar().showMessage("Подключение ядра: ожидаю остановки локальных защит…")
        self._drain()

    def _request_exit(self):
        if self.progress is None or self.window._quitting:
            return
        try:
            self.window.quit_app()
        finally:
            # Пока открыт запрос пароля, подключение может завершиться.
            if self.progress is not None and not self.window._quitting:
                self.progress.reset()
                self.progress.show()

    def _drain(self):
        self.pending = True
        def job():
            try:
                if not self.drain.run():
                    result = {"ready": False}
                else:
                    client = self.client
                    status = client.call("status")
                    # Не заменять папки/политику других сеансов и не выключать службу.
                    if self.snapshot["protection"]:
                        folders = sorted(set(status["folders"]) | set(self.snapshot["folders"]))
                        status = client.call("protection.set", on=True, folders=folders)
                    result = {"ready": True, "status": status,
                              "guards": client.call("guards.refresh"), "vpn": client.call("vpn.status")}
            except Exception as error:  # noqa: BLE001 — без commit; локальные handles не выбрасываются
                from diag.log import get
                get("service").exception("Переход на ядро не завершён")
                result = {"ready": False, "error": type(error).__name__}
            self.drained.emit(result)
        threading.Thread(target=job, daemon=True, name="backend-handoff").start()

    def _enable(self):
        if self.progress is not None:
            self.progress.hide()
            self.progress.deleteLater()
            self.progress = None
        for widget, enabled in self.disabled:
            try:
                widget.setEnabled(enabled)
            except RuntimeError:  # окно уже закрыто
                pass
        self.disabled = []

    def _on_drain(self, result):
        self.pending = False
        window = self.window
        if window._quitting:
            self.client.close()
            window._service_handoff = False
            self._enable()
            window.close()
            return
        if not result["ready"]:
            window.statusBar().showMessage(
                "Переход на ядро ожидает завершения локальных потоков или восстановления канала. "
                "Локальные защиты останавливаются; VPN не изменён.")
            # Не создавать новые локальные компоненты при ещё живых старых потоках.
            # Следующий тик повторит тот же Drain, сохранив их ссылки.
            return
        from service import remote
        import launcher
        remote.install(self.client)
        launcher.configure(self.client)
        window.monitor = None
        window.net_monitor = None
        for key in ("launch_guard", "stealer_guard", "amsi_server", "pslog_watch", "memwatch"):
            setattr(window, key, None)
        # Состояние службы принимается без перезаписи её guards настройками GUI.
        window.attach_service(self.client)
        window._service_handoff = False
        self._enable()
        window._apply_service_status(result["status"], adopt_folders=True, configure_guards=False)
        window._show_service_guards(result["guards"])
        if self.snapshot["network"]:
            window.toggle_network()
        vpn = window.tool_windows.get("vpn")
        if vpn is not None:
            vpn.adopt_service_status(result["vpn"])
        window.refresh_quarantine()
        window.recovery_journal_changed()
        window.statusBar().showMessage("Подключено фоновое ядро. VPN автоматически не переподключался.", 12000)
        self.timer.stop()
        self.drain = None
        self.client = None  # Владение передано окну.
