"""Проверки индикаторов и свойств на подставных задачах без доступа к системе."""
import os
import threading
from types import SimpleNamespace
from unittest.mock import Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QDialog, QPushButton, QVBoxLayout

from processmanager import memview, window
from service import toolclient, toolviews
from ui.widgets import TaskProgress


@pytest.fixture(autouse=True)
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def jobs(monkeypatch):
    queued = []
    monkeypatch.setattr(threading.Thread, "start", lambda thread: queued.append(thread.run))
    monkeypatch.setattr("ui.access.ToolAdminButton.refresh", lambda *args: None)
    monkeypatch.setattr(toolclient, "available", lambda key=None: False)
    return queued


def test_progress_busy_counted_and_reset():
    bar = TaskProgress("Проверка")
    assert bar.isHidden()
    bar.start()
    assert not bar.isHidden() and bar.maximum() == 0
    bar.process_update("Проверено процессов: 8/10")
    for value in ("ошибка", "Проверено процессов: 1/0", "Проверено процессов: 11/10"):
        bar.process_update(value)
    assert (bar.value(), bar.maximum()) == (8, 10)
    bar.finish()
    assert bar.isHidden()
    bar.start()
    assert bar.maximum() == 0 and "8" not in bar.toolTip()
    bar.close()


def test_memory_batch_progress_does_not_rewind_and_stops(jobs):
    scan = memview.InjectionScanDialog()
    assert not scan.progress.isHidden() and scan.progress.maximum() == 0
    scan.bridge.batch.emit("Проверено процессов: 7/12")
    scan.bridge.progress.emit(2, 12, None)
    assert scan.progress.value() == 7
    scan.bridge.progress.emit(8, 12, None)
    assert scan.progress.value() == 8
    scan.btn_stop.click()
    scan.bridge.batch.emit("Проверено процессов: 9/12")
    assert "Останавливаю" in scan.status.text()
    scan.bridge.finished.emit()
    assert scan.progress.isHidden() and "Остановлено" in scan.status.text()


def test_memory_batch_reports_failure(jobs, monkeypatch):
    scan = memview.InjectionScanDialog()
    monkeypatch.setattr(scan, "_scan", Mock(side_effect=OSError("ошибка чтения")))
    jobs.pop()()
    assert scan.progress.isHidden() and not scan.btn_stop.isEnabled()
    assert "ошибка чтения" in scan.status.text() and "Готово" not in scan.status.text()


def test_single_memory_refresh_waits_for_completion(jobs, monkeypatch):
    monkeypatch.setattr(toolviews, "memory_report", Mock(side_effect=OSError("недоступно")))
    view = memview.MemoryDialog(123, "test")
    view.start()
    assert len(jobs) == 1 and not view.refresh.isEnabled()
    jobs.pop()()
    assert "недоступно" in view.summary.text()
    assert view.progress.isHidden() and view.refresh.isEnabled()


def test_process_scan_finishes_once_on_broker_failure(jobs, monkeypatch):
    monkeypatch.setattr(toolclient, "available", lambda key: True)
    monkeypatch.setattr(toolviews, "process_batch", Mock(side_effect=RuntimeError("ядро")))
    view = SimpleNamespace(bridge=window.Bridge(), _scan_cancel=threading.Event())
    view._mem_scan_loop = lambda *a: window.ProcessWindow._mem_scan_loop(view, *a)
    view._broker_mem_scan = lambda *a: window.ProcessWindow._broker_mem_scan(view, *a)
    done = []
    view.bridge.mem_done.connect(done.append)
    window.ProcessWindow._run_mem_scan(view, [], "memory")
    assert done == [True]


def test_properties_load_tabs_independently_and_close_during_refresh(jobs, monkeypatch):
    details = Mock(return_value="Описание")
    activity = Mock(return_value="Активность")
    monkeypatch.setattr(window, "process_details", details)
    monkeypatch.setattr(window, "_activity", activity)
    dialog = window.PropertiesDialog(None, SimpleNamespace(pid=72, created=4., name="test"))
    dialog.show()
    assert len(jobs) == 1 and not dialog.refresh.isEnabled()
    dialog.tabs.setCurrentIndex(1)
    assert dialog.tabs.tabText(1) == "Сведения о активности процесса"
    jobs.pop()()
    assert dialog.copy.isEnabled() and dialog.progress.isHidden()
    activity.assert_called_once_with(72, 4.)
    dialog.tabs.setCurrentIndex(0)
    assert not dialog.progress.isHidden() and len(jobs) == 1
    jobs.pop()()
    assert [v.toPlainText() for v in dialog.views] == ["Описание", "Активность"]
    dialog.tabs.setCurrentIndex(1)
    assert not jobs
    dialog.refresh.click()
    dialog.close()
    QCoreApplication.sendPostedEvents(dialog, QEvent.Type.DeferredDelete)
    jobs.pop()()


def test_process_activity_broker_and_pid_reuse(monkeypatch):
    reference = Mock(return_value="ref")
    run = Mock(return_value="история")
    monkeypatch.setattr(toolviews, "process_reference", reference)
    monkeypatch.setattr(toolclient, "available", lambda key: True)
    monkeypatch.setattr(toolclient, "run", run)
    assert window._activity(123, 7.) == "история"
    reference.assert_called_once_with(123, 7.)
    run.assert_called_once_with("process.story", ref="ref")
    monkeypatch.setattr(toolclient, "available", lambda key: False)
    proc = Mock()
    proc.create_time.side_effect = [7., 7., 7., 8.]
    monkeypatch.setattr("psutil.Process", lambda pid: proc)
    monkeypatch.setattr("processmanager.story.render", lambda pid: "тест")
    assert "\n\nтест" in window._activity(123, 7.)
    with pytest.raises(ValueError, match="PID"):
        window._activity(123, 7.)


def test_driver_and_autorun_failures_restore_controls(jobs):
    from autoruns.window import AutorunsWindow
    from toolbox.driverswindow import DriversWindow
    from toolbox.extwindow import ExtensionsWindow

    drivers = DriversWindow()
    drivers.scan()
    drivers.bridge.progress.emit(3, 5)
    assert drivers.progress.value() == 3 and not drivers.btn_scan.isEnabled()
    drivers.bridge.done.emit([], "Ошибка")
    assert drivers.progress.isHidden() and drivers.btn_scan.isEnabled()
    startup = AutorunsWindow()
    startup.scan()
    startup.bridge.count.emit(2, 7)
    assert startup.progress.value() == 2
    startup.bridge.failed.emit("Ошибка")
    assert startup.progress.isHidden() and startup.btn_scan.isEnabled()
    ext = ExtensionsWindow()
    ext.refresh()
    assert not ext.progress.isHidden()
    ext.bridge.done.emit("Ошибка", [])
    assert ext.progress.isHidden() and ext.btn_refresh.isEnabled()


def test_usb_and_recovery(jobs, monkeypatch):
    from usbguard import window as usb
    from recovery.window import RecoveryWindow

    monkeypatch.setattr(usb, "removable_drives", lambda: [("Z:\\", "test")])
    monkeypatch.setattr(usb, "check_drive", Mock(side_effect=OSError("Ошибка чтения")))
    drive = usb.UsbWindow()
    drive.check()
    assert not drive.progress.isHidden()
    jobs.pop()()
    assert drive.progress.isHidden() and "Ошибка чтения" in drive.status.text()
    repair = RecoveryWindow()
    repair.command_progress.start()
    repair.on_output("Выполнено 12,5 %\r")
    assert repair.command_progress.value() == 125
    repair._set_busy(True)
    assert not repair.progress.isHidden()
    repair._set_busy(False)
    assert repair.progress.isHidden()


def test_vpn_parallel_tasks_and_connecting(jobs):
    from vpn import routingwindow, window as vpn

    owner = QDialog()
    QVBoxLayout(owner)
    done = Mock()
    routingwindow.run_job(owner, lambda: 1, done)
    routingwindow.run_job(owner, Mock(side_effect=OSError("сеть")), done)
    jobs.pop()()
    assert not owner._job_progress.isHidden()
    jobs.pop()()
    assert owner._job_progress.isHidden() and done.call_count == 2
    owner.progress = TaskProgress("VPN")
    owner.layout().addWidget(owner.progress)
    for name in ("ping_btn", "probe_btn", "leak_btn", "netdiag_btn"):
        setattr(owner, name, QPushButton(owner))
    owner.backend = SimpleNamespace(state=vpn.backends.CONNECTING)
    vpn.VpnWindow._sync_progress(owner)
    assert not owner.progress.isHidden()
    owner.backend.state = vpn.backends.CONNECTED
    owner.probe_btn.setEnabled(False)
    vpn.VpnWindow._sync_progress(owner)
    assert not owner.progress.isHidden()
    owner.probe_btn.setEnabled(True)
    vpn.VpnWindow._sync_progress(owner)
    assert owner.progress.isHidden()


def test_file_tasks_ignore_old_results(jobs, monkeypatch, tmp_path):
    from analyzer import codeview, fpwindow

    tab = codeview.CodeTab()
    region = SimpleNamespace(size=1024, title="Тест")
    monkeypatch.setattr(codeview.disasm, "load_pe_map", lambda path: SimpleNamespace(regions=[region]))
    tab.set_file(tmp_path / "demo", True)
    tab.mode.setCurrentIndex(codeview.MODE_DISASM)
    assert not tab.progress.isHidden()
    tab._on_done(tab._request - 1, "", "", "")
    assert not tab.progress.isHidden()
    tab.set_file(None, False)
    assert tab.progress.isHidden()
    tab.strings.set_file(tmp_path / "demo")
    tab.strings._on_done(tab.strings._request - 1, [], "")
    assert not tab.strings.progress.isHidden()
    tab.strings.set_file(None)
    assert tab.strings.progress.isHidden()
    monkeypatch.setattr(fpwindow.FalsePositiveWindow, "refresh_excluded", Mock())
    fp = fpwindow.FalsePositiveWindow()
    fp.start(str(tmp_path))
    fp._on_done(fp._request - 1, False)
    assert not fp.progress.isHidden()
    fp._on_failure(fp._request, "Ошибка проверки")
    assert fp.progress.isHidden() and fp.start_btn.isEnabled()


def test_firewall_refresh_coalesces_repeated_requests(jobs, monkeypatch):
    from networkmonitor import panels

    monkeypatch.setattr(panels.firewall, "list_rules", Mock(return_value=[]))
    system = Mock(side_effect=OSError("ошибка чтения"))
    monkeypatch.setattr(panels.firewall, "list_system_rules", system)
    panel = panels.BlockPanel()
    panel.refresh()
    panel.chk_system.click()
    panel.refresh()
    assert len(jobs) == 1
    jobs.pop()()
    assert len(jobs) == 1 and not panel.progress.isHidden()
    jobs.pop()()
    system.assert_called_once()
    assert panel.progress.isHidden() and "ошибка чтения" in panel.status.text()


def test_report_failure_restores_gui_without_real_bench(jobs, monkeypatch):
    from bench import reportwindow

    sampler = Mock()
    monkeypatch.setattr(reportwindow, "Sampler", lambda report: sampler)
    monkeypatch.setattr(reportwindow.resources, "run_all", Mock(side_effect=RuntimeError("ошибка")))
    restore = Mock()
    window = reportwindow.ResourceReportWindow(prepare=lambda: "test", restore=restore)
    window.start()
    assert not window.progress.isHidden()
    jobs.pop()()
    restore.assert_called_once_with("test")
    sampler.stop.assert_called_once()
    assert "ошибка" in window.status.text() and window.progress.isHidden()


def test_link_progress_continues_after_download_and_clears_on_error(jobs, tmp_path):
    from toolbox.windows import LinkCheckWindow, PasswordLeakWindow

    link = LinkCheckWindow()
    link._on_downloaded(tmp_path / "test.bin", "")
    assert not link.bar.isHidden() and link.bar.maximum() == 0
    link._on_downloaded(None, "ошибка")
    assert link.bar.isHidden()
    leak = PasswordLeakWindow()
    leak.edit.setText("test")
    leak.check()
    assert not leak.progress.isHidden() and not leak.edit.text()
    leak.bridge.done.emit(None, "ошибка")
    assert leak.progress.isHidden() and leak.btn.isEnabled()


def test_first_snapshot_and_memory_progress_are_independent(jobs, monkeypatch):
    monkeypatch.setattr(window, "Enricher", Mock())
    monkeypatch.setattr(window, "is_admin", lambda: False)
    manager = window.ProcessWindow()
    assert not manager.loading.isHidden() and manager.mem_progress.isHidden()
    manager.on_snapshot([])
    assert manager.loading.isHidden()
    manager._start_mem_scan([])
    manager._memory_status("Проверено процессов: 3/8")
    manager.on_snapshot([])
    assert not manager.mem_progress.isHidden() and manager.mem_progress.value() == 3
    manager.on_mem_done(True)
    assert manager.mem_progress.isHidden()
    assert "props" in manager.actions and "story" not in manager.actions
