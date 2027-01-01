"""Проверки страниц главного окна без запуска служб и системных действий."""
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QObject, QPoint, Qt, QTime
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QMainWindow, QMessageBox, QPushButton

import appinfo
from ui import access, cards, pages, settings, theme
from ui.protect_journal import ProtectJournalPage
from recovery import threatlog


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_only_current_schedule_notice_can_trigger_action(monkeypatch):
    from mainwindow import scans

    monkeypatch.setattr(scans.activity, "record", Mock())
    window = SimpleNamespace(notifier=Mock(), _show_schedule_bar=Mock(), _on_schedule_toast=Mock())
    scans.ScansMixin._remind(window, "Полная проверка")
    old_action = window.notifier.show.call_args.args[-1]
    scans.ScansMixin._remind(window, "Быстрая проверка")
    old_action("skip")
    window._on_schedule_toast.assert_not_called()
    window.notifier.show.call_args.args[-1]("now")
    window._on_schedule_toast.assert_called_once_with("now")


def test_folder_refresh_requires_selected_path(app, tmp_path):
    from analyzer.folderview import FolderView

    view = FolderView()
    refresh = next(button for button in view.findChildren(QPushButton) if button.text() == "Обновить")
    requests = QSignalSpy(view.scan_folder)
    refresh.click()
    assert requests.count() == 0
    view.folder = str(tmp_path)
    refresh.click()
    assert requests.count() == 1 and requests.at(0) == [str(tmp_path)]
    view.close()


def test_vpn_distinguishes_missing_failed_and_zero_ping(app):
    from PySide6.QtWidgets import QComboBox, QTableWidget
    from vpn.window import VpnWindow

    profiles = [SimpleNamespace(name=s, title=s, server=s) for s in ("one", "two", "three", "four")]
    window = SimpleNamespace(
        profiles=profiles, profile_table=QTableWidget(0, 3), cmb_profile=QComboBox(),
        _pings={"two|two": None, "three|three": 0.0, "four|four": 32.6}, _on_select=Mock())
    VpnWindow._fill_profiles(window, 0)
    assert [window.profile_table.item(i, 2).text() for i in range(4)] == ["—", "нет ответа", "0 мс", "33 мс"]


@pytest.fixture
def preferences(app, monkeypatch):
    monkeypatch.setattr(settings, "autostart_gui_enabled", lambda: False)
    monkeypatch.setattr("scanner.cpucores.efficiency_cpus", lambda: [])
    monkeypatch.setattr("scanner.cpucores.describe", lambda: "CPU")
    monkeypatch.setattr(settings, "set_", Mock())
    return pages.SettingsPage()


def test_dashboard_status_actions_and_locks(app):
    page = pages.DashboardPage()
    info = dict(protection=True, network=True, quarantine=1, whitelist=0, last_scan="",
                db_updated=time.time(), events=[("10:30", "Событие", "warning")])
    page.refresh(info)
    assert page.hero.property("banner") == "good" and page.events.item(0, 2).text() == "Событие"
    page.refresh({**info, "db_updated": 0, "events": []})
    assert page.hero.property("banner") == "warn" and not page.events.rowCount()
    page.refresh({**info, "protection": False})
    assert page.hero.property("banner") == "bad"
    opened = []
    page.open_journal.connect(lambda: opened.append("journal"))
    for name in ("btnAllEvents", "btnOpenJournal"):
        page.findChild(QPushButton, name).click()
    assert opened == ["journal", "journal"]
    page.set_button_visible("btnOpenJournal", False)
    assert all(page.findChild(QPushButton, n).isHidden() for n in ("btnAllEvents", "btnOpenJournal"))


def test_tool_search_keeps_gate_and_original_handler(app, monkeypatch):
    window = SimpleNamespace(tool_blocked=Mock(return_value=True))
    handler = Mock()
    monkeypatch.setitem(pages.HANDLERS, "btnDrivers", handler)
    monkeypatch.setattr(access, "allowed", lambda name: name != "btnDrivers")
    page = pages.ToolsPage(window)
    assert set(page.TILES) == set(access.TOOL_LOCKS)
    page.search.setText("  loldrivers  ")
    visible = [key for key in page.TILES if not page.findChild(QPushButton, key).isHidden()]
    assert visible == ["btnDrivers"]
    drivers = page.findChild(QPushButton, "btnDrivers")
    assert not page._locks["btnDrivers"].isHidden() and drivers.toolTip() == access.LOCKED_TIP
    drivers.click()
    window.tool_blocked.assert_called_once_with("btnDrivers")
    handler.assert_not_called()
    monkeypatch.setattr(access, "allowed", lambda name: True)
    page.apply_access()
    assert page._locks["btnDrivers"].isHidden()
    drivers.click()
    handler.assert_called_once_with(window)
    page.search.setText("нет такого инструмента")
    assert not page._label("hintEmpty").isHidden()
    page.search.clear()
    assert all(not page.findChild(QPushButton, key).isHidden() for key in page.TILES)


def test_themes_and_loading_settings_do_not_rewrite_preferences(preferences):
    page = preferences
    page.load_values()
    settings.set_.assert_not_called()
    changed = QSignalSpy(page.changed)
    assert page._theme_timer.interval() == 1000 and page._theme_timer.isSingleShot()
    for i, (_, title) in enumerate(theme.THEMES):
        page.theme_picker.group.button(i).click()
        assert page.theme_picker.group.checkedId() == i == page.cmb_theme.currentIndex()
        assert page._label("badgeTheme").text() == title
    settings.set_.assert_not_called()
    assert changed.count() == 0
    assert changed.wait(2500)
    assert changed.count() == 1 and changed.at(0) == ["general/theme", theme.THEME_IDS[-1]]
    settings.set_.assert_called_once_with("general/theme", theme.THEME_IDS[-1])


def test_theme_delay_restarts_and_reset_discards_pending_selection(preferences):
    page = preferences
    initial = page.cmb_theme.currentIndex()
    buttons = page.theme_picker.group
    buttons.button((initial + 1) % len(theme.THEMES)).click()
    QTest.qWait(120)
    remaining = page._theme_timer.remainingTime()
    buttons.button((initial + 2) % len(theme.THEMES)).click()
    assert 0 < remaining < page._theme_timer.remainingTime()
    buttons.button(initial).click()
    assert not page._theme_timer.isActive()
    buttons.button((initial + 1) % len(theme.THEMES)).click()
    page.load_values()
    assert not page._theme_timer.isActive() and buttons.checkedId() == initial
    settings.set_.assert_not_called()


def test_settings_switch_back_reopen_and_expiry(preferences, monkeypatch):
    page = preferences
    requested = Mock()
    page.advanced_requested.connect(requested)
    page.btn_advanced.click()
    requested.assert_called_once()
    assert page.admin_panel.isHidden()
    monkeypatch.setattr(access, "temporary", lambda key: key == "settings")
    page.set_debug(True)
    assert [page.tabs.tabText(i) for i in range(page.tabs.count())] == [
        "Общие", "Запуск и доступ", "Проверка", "Ограничения", "Диагностика"]
    assert page.tabs.currentIndex() == 1
    page.tabs.setCurrentIndex(2)
    assert all(page.findChild(QObject, name) is None for name in
               ("chkDecoys", "chkLaunchGuard", "chkStealerGuard", "moreSettings"))
    for control in (page.cmb_scan_mode, page.chk_ecores, page.lbl_scan_mode, page.lbl_ecores):
        assert page._more_scan.isAncestorOf(control)
    assert not page._more_scan.isHidden()
    page.tabs.setCurrentIndex(3)
    assert all(not box.isHidden() for box in page.locks.values())
    page.tabs.setCurrentIndex(0)
    assert page.admin_panel.isHidden() and not page.general_panel.isHidden()
    page.open_admin()
    assert not page.admin_panel.isHidden()
    requested.assert_called_once()
    page.set_debug(False)
    assert page.admin_panel.isHidden() and page.group_locks.isHidden()
    assert page.tabs.currentIndex() == 0 and not page._more_scan.isVisible()
    assert not any(page.tabs.isTabVisible(i) or page.sections[i].isEnabled() for i in range(1, 5))
    assert page.findChild(QPushButton, "btnCollectInfo") is None


def test_schedule_columns_and_time_buttons(preferences):
    page = preferences
    page.set_debug(True)
    page.chk_schedule.setChecked(True)
    page.show()
    kind, period, clock = page.cmb_schedule_kind, page.cmb_schedule_period, page.time_schedule
    for width in (880, 1380):
        page.resize(width, 540)
        QApplication.processEvents()
        assert kind.x() == period.x()
        assert period.geometry().right() < clock.x()
        assert kind.geometry().right() == clock.geometry().right()
    kind.setCurrentIndex(0)
    period.setCurrentIndex(0)
    kind.setCurrentIndex(1)
    period.setCurrentIndex(3)
    settings.set_.assert_any_call("schedule/kind", "quick")
    settings.set_.assert_any_call("schedule/period", "3m")
    clock.setTime(QTime(12, 0))
    clock.setCurrentSection(clock.Section.HourSection)
    for y, hour in ((clock.height() // 4, 13), (3 * clock.height() // 4, 12)):
        QTest.mouseClick(clock, Qt.MouseButton.LeftButton, pos=QPoint(clock.width() - 13, y))
        assert clock.time() == QTime(hour, 0)
        settings.set_.assert_called_with("schedule/time", f"{hour}:00")
    page.chk_schedule.click()
    assert not any(w.isEnabled() for w in (kind, period, clock))
    page.close()


def test_password_actions_share_one_row(preferences):
    debug = pages.DebugPage(None, Mock(has_own_password=Mock(return_value=True)))
    preferences.add_admin_group(debug.group_access)
    preferences.set_debug(True)
    password, reset = debug.btn_set_password, debug.btn_remove_password
    assert password.parentWidget() is reset.parentWidget() is debug.group_access
    assert preferences.admin_panel.isAncestorOf(password)
    preferences.resize(960, 540)
    preferences.show()
    QApplication.processEvents()
    assert password.y() == reset.y() and 0 <= reset.x() - password.geometry().right() <= 16
    preferences.close()


def test_reset_rechecks_access_after_confirmation(preferences, monkeypatch):
    reset = Mock()
    monkeypatch.setattr(settings, "reset", reset)
    monkeypatch.setattr(settings, "set_autostart", Mock())
    monkeypatch.setattr(QMessageBox, "question", Mock(return_value=QMessageBox.StandardButton.Yes))
    preferences.btn_reset.click()
    QMessageBox.question.assert_not_called()
    preferences.set_debug(True)
    preferences.tabs.setCurrentIndex(0)
    monkeypatch.setattr(access, "temporary", Mock(side_effect=[True, False]))
    preferences.btn_reset.click()
    QMessageBox.question.assert_called_once()
    reset.assert_not_called()
    settings.set_autostart.assert_not_called()


@pytest.mark.parametrize("url", ["", "http://example.org", "file:///C:/test", "https://", "https://user@example.org"])
def test_support_rejects_missing_or_unsafe_link(app, monkeypatch, url):
    monkeypatch.setattr(appinfo, "SUPPORT_URL", url)
    monkeypatch.setattr(pages.QDesktopServices, "openUrl", Mock())
    monkeypatch.setattr(pages.QToolTip, "showText", Mock())
    page = pages.AboutPage()
    page.support.click()
    pages.QDesktopServices.openUrl.assert_not_called()
    pages.QToolTip.showText.assert_called_once()


def test_support_opens_only_configured_page_and_handles_failure(app, monkeypatch):
    url = "https://example.org/support?app=StretchBIT"
    monkeypatch.setattr(appinfo, "SUPPORT_URL", " " + url + " ")
    monkeypatch.setattr(pages.QDesktopServices, "openUrl", Mock(side_effect=[True, False]))
    monkeypatch.setattr(pages.QToolTip, "showText", Mock())
    page = pages.AboutPage()
    page.support.click()
    assert pages.QDesktopServices.openUrl.call_args.args[0].toString() == url
    pages.QToolTip.showText.assert_not_called()
    page.support.click()
    pages.QToolTip.showText.assert_called_once()


def test_journal_filters_keep_actions_on_visible_current_records(app, monkeypatch, tmp_path):
    records = [dict(id=str(n), time="2026-03-01T10:00", path=str(tmp_path / folder / "demo.bin"),
                    text="Проверка", level="suspicious", status=status)
               for n, (folder, status) in enumerate([("dir", threatlog.FOUND), ("dir2", threatlog.QUARANTINED),
                                                     ("dir", threatlog.DISMISSED)])]
    monkeypatch.setattr(threatlog, "merged", lambda done: records if done else records[:2])
    monkeypatch.setattr(threatlog, "exists", lambda path: True)
    page = ProtectJournalPage()
    opened = []
    page.analyze.connect(opened.append)
    page.tree.selectAll()
    assert len(page._selected()) == 2 and page.open_file.isHidden()
    page.show_folder(str(tmp_path / "dir"), "Итог")
    assert page._selected() == [records[0]] and not page.scan_summary.isHidden()
    assert page.file_actions["restore"].isHidden()
    page.open_file.click()
    assert opened == [records[0]["path"]]
    records[0] = {**records[0], "status": threatlog.QUARANTINED}
    page.open_file.click()
    assert len(opened) == 1
    page.search.clear()
    assert page.scan_summary.isHidden() and page._selected() == [records[0]]
    page.history_cb.setChecked(True)
    page.state_filter.setCurrentIndex(page.state_filter.findData(threatlog.DISMISSED))
    page.tree.topLevelItem(2).setSelected(True)
    assert page._selected() == [records[2]] and page.file_actions["delete"].isHidden()
    page.history_cb.setChecked(False)
    assert page.selection_card.isHidden() and not page._selected() and page.state_filter.currentIndex() == 0


def test_compact_file_tabs_and_expand_restore_code(app, monkeypatch):
    from analyzer.scanpage import ScanPage
    from analyzer.codeview import MODE_HEX, MODE_OVERVIEW

    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    page = ScanPage()
    area = cards.scroll(page)
    area.resize(950, 570)
    area.show()
    file = page.file_view
    page.stack.setCurrentWidget(file)
    file.banner.setText("Результат проверки")
    tab, decomp = file.code_tab, file.decompile_tab
    file.tabs.setCurrentWidget(tab)
    tab.set_view(SimpleNamespace(title="Код", note="Тест", text="demo", language="text", findings=[]))
    QApplication.processEvents()
    assert tab.findings.isHidden() and page.title.isHidden()
    assert area.verticalScrollBar().maximum() == 0
    assert tab.edit.viewport().height() >= 300
    finding = SimpleNamespace(category="text", value="demo", title="Тест", line=1)
    tab.set_view(SimpleNamespace(title="Код", note="Тест", text="demo", language="text",
                                 findings=[finding]))
    assert tab.findings.isVisible()
    file.btn_focus.click()
    assert tab.findings.isHidden() and not page.path_edit.isVisible() and file.banner.isVisible()
    tab.mode.setCurrentIndex(MODE_HEX)
    assert tab.strings.isHidden()
    QTest.keyClick(tab.edit, Qt.Key.Key_Escape)
    assert tab.strings.isVisible() and page.path_edit.isVisible()
    tab.mode.setCurrentIndex(MODE_OVERVIEW)
    assert tab.findings.isVisible()
    file.tabs.setCurrentWidget(decomp)
    decomp._show("int demo;", "c", "Тест")
    QApplication.processEvents()
    width = decomp.code.width()
    assert width > decomp.tree.width() and area.verticalScrollBar().maximum() == 0
    file.btn_focus.click()
    QApplication.processEvents()
    assert decomp.tree.isHidden() and decomp.code.width() > width
    assert file.banner.isVisible() and decomp._export_text == decomp.code.toPlainText() == "int demo;"
    file.tabs.setCurrentIndex(0)
    assert file.btn_focus.isHidden() and not file.btn_focus.isChecked()
    assert page.path_edit.isVisible() and file.actions_bar.isVisible()
    file.tabs.setCurrentWidget(decomp)
    assert decomp.tree.isVisible()
    file.btn_focus.click()
    page.stack.setCurrentWidget(page.folder_view)
    assert page.path_edit.isVisible() and not file.btn_focus.isChecked()
    page.stack.setCurrentWidget(file)
    file.btn_focus.click()
    file._clear_report()
    assert page.path_edit.isVisible() and not file.btn_focus.isChecked()
    assert not decomp.code.toPlainText()
    page.shutdown()
    area.close()


def test_scan_start_folder_and_hidden_selection(app, tmp_path, monkeypatch):
    from analyzer.scanpage import ScanPage
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    monkeypatch.setattr("diag.features.begin", Mock())
    monkeypatch.setattr("diag.features.end_if_active", Mock())
    monkeypatch.setattr("scanner.pool.get_pool", lambda: SimpleNamespace(cores_text=lambda: "тест"))
    monkeypatch.setattr("recovery.activity.record", Mock())
    paths = [tmp_path / "a.exe", tmp_path / "b.pdf"]
    for path in paths:
        path.touch()
    scan = ScanPage()
    assert scan.btn_up.isHidden()
    scan.path_edit.setText(str(tmp_path))
    scan.btn_scan.click()
    page = scan.folder_view
    assert scan.stack.currentWidget() is page and not scan.btn_up.isHidden()
    page._on_checked(page._request, [(str(paths[0]), "suspicious", "Проверить: причина"),
                                     (str(paths[1]), "clean", "Угроз не найдено")])
    page.tree.setCurrentItem(page._items[str(paths[1])])
    assert page.btn_analyze.isEnabled()
    page.hits_only.setChecked(True)
    assert not page.btn_analyze.isEnabled() and not page._selected()
    page.search.setText("причина")
    assert not page._items[str(paths[0])].isHidden()
    page._on_finished(page._request, 0, 1, 0, "")
    assert page.banner.property("banner") == "warn"
    show = Mock()
    page.journal_requested.connect(show)
    page.banner.findChild(QPushButton).click()
    show.assert_called_once_with(str(tmp_path), page.summary.text())


def test_network_search_levels_and_reset(app, monkeypatch):
    from mainwindow.network import NetworkMixin

    class Window(NetworkMixin, QMainWindow):
        pass

    monkeypatch.setattr("recovery.activity.record", Mock())
    monkeypatch.setattr("mainwindow.network.terminate_process", Mock())
    window = Window()
    window.net_monitor = None
    window.net_alerts = []
    window.setCentralWidget(window._build_network_tab())
    for i, level in enumerate(("warning", "critical")):
        window.on_net_event("alert", SimpleNamespace(level=level, name=f"app{i}", detail="проверка", pid=i + 1,
                                                     remote="example.org", exe="", time="10:00", rule="BEACON"))
    window.net_table.selectRow(0)
    assert window.kill_btn.isEnabled()
    window.net_level.setCurrentIndex(window.net_level.findData("critical"))
    assert not window.kill_btn.isEnabled() and window.net_table.isRowHidden(0)
    window.net_search.setText("app0")
    assert window.net_table.isRowHidden(1)
    window.net_search.clear()
    window.net_table.selectRow(1)
    assert "app1" in window.net_hint.text()
    monkeypatch.setattr(window.dns_panel, "add", Mock())
    window.on_net_event("dns", object())
    assert window._net_metrics["DNS"][2].text() == "1"
    window.clear_net_alerts()
    assert not window.kill_btn.isEnabled() and not window.net_table.rowCount()


@pytest.mark.parametrize("protocol", ["dns", "tls"])
def test_network_only_suspicious_skips_informational_rows(app, protocol):
    from networkmonitor.netmon import DnsRecord, TlsRecord
    from networkmonitor.panels import DnsPanel, TlsPanel

    panel = DnsPanel() if protocol == "dns" else TlsPanel()
    for level in ("info", "warning", "critical", ""):
        record = (DnsRecord("10:00", 4, "System", "", "sample.example", "", "DGA", level)
                  if protocol == "dns" else
                  TlsRecord("10:00", 4, "System", "", "192.0.2.1:443", "sample.example", "", "", "DGA", level))
        panel.add([record])
    panel.only_flagged.click()
    assert [panel.table.isRowHidden(i) for i in range(4)] == [True, False, False, True]
    panel.only_flagged.click()
    assert not any(panel.table.isRowHidden(i) for i in range(4))
    panel.close()


def test_testing_filter_does_not_mark_a_hidden_feature(app, monkeypatch):
    from diag import features, testpanel
    keys = list(features.FEATURES)[:2]
    monkeypatch.setattr(features, "runs", lambda: {keys[0]: {"ok": False}, keys[1]: {"ok": True}})
    monkeypatch.setattr(features, "baseline", lambda: {keys[1]: {"version": "1"}})
    monkeypatch.setattr(features, "mark_ok", Mock())
    monkeypatch.setattr(testpanel, "_comment_counts", lambda: dict.fromkeys(features.FEATURES, 0))
    page = testpanel.TestingPage()
    page.table.selectRow(0)
    page.refresh()
    assert page._selected() == keys[0]
    page.state_filter.setCurrentText("Исправно")
    assert page._selected() is None
    page._mark()
    features.mark_ok.assert_not_called()
    page.table.selectRow(1)
    page.selection_buttons[0].click()
    features.mark_ok.assert_called_once_with(keys[1])
    page.search.setText("несуществующий раздел")
    assert page._selected() is None and not page.selection_buttons[0].isEnabled()
    page.deleteLater()


@pytest.fixture
def journal_selection(app, monkeypatch, tmp_path):
    monkeypatch.setattr(threatlog, "THREATS_FILE", tmp_path / "threats.json")
    monkeypatch.setattr("quarantine.list_quarantine", lambda **kw: [])
    monkeypatch.setattr(QMessageBox, "warning", Mock())
    monkeypatch.setattr(QMessageBox, "question", Mock(return_value=QMessageBox.StandardButton.Yes))
    page = ProtectJournalPage()

    def select(*paths):
        ids = [threatlog.add(str(path), "suspicious", "Проверка") for path in paths]
        page.refresh()
        page.tree.selectAll()
        return page, ids

    yield select
    page.deleteLater()


@pytest.mark.parametrize("key", ["whitelist", "quarantine", "delete"])
def test_missing_and_event_from_journal_actions(journal_selection, tmp_path, key, monkeypatch):
    from analyzer import fileops
    for target in ("quarantine.quarantine_file", "quarantine.delete_file"):
        monkeypatch.setattr(target, Mock(side_effect=AssertionError))
    monkeypatch.setattr(fileops, "whitelist_file", Mock(side_effect=AssertionError))
    monkeypatch.setattr(fileops, "quarantine", Mock(side_effect=AssertionError))
    page, ids = journal_selection(tmp_path / "gone", "PowerShell (PID 53)")
    assert "dismiss" not in page.file_actions
    page.file_actions[key].click()
    QMessageBox.question.assert_not_called()
    QMessageBox.warning.assert_called_once()
    text = QMessageBox.warning.call_args.args[2]
    assert "Файла уже нет" in text and "событий без пути" in text
    assert not page.tree.topLevelItemCount()
    page.history_cb.click()
    assert page.tree.topLevelItemCount() == 2
    assert all(threatlog.get(key)["status"] == threatlog.DISMISSED for key in ids)


def test_missing_from_menu_and_details(journal_selection, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMenu
    page, _ = journal_selection(tmp_path / "one")

    class TestMenu(QMenu):
        def exec(self, *args, **kwargs):
            items = {a.text(): a for a in self.actions()}
            assert "Убрать из списка" not in items
            assert all(items[name].isEnabled() for name in ("Разрешить", "В карантин", "Удалить"))
            items["В карантин"].trigger()

    monkeypatch.setattr("ui.protect_journal.QMenu", TestMenu)
    page._menu(QPoint())
    assert not page.tree.topLevelItemCount()
    page, _ = journal_selection(tmp_path / "two")
    details = Mock()
    monkeypatch.setattr("ui.details.show_details", details)
    page.describe(page.tree.topLevelItem(0))
    actions = dict(details.call_args.args[3])
    assert "В карантин" in actions and "Удалить" in actions
    actions["Разрешить"](Mock())
    assert not page.tree.topLevelItemCount()


@pytest.mark.parametrize("key", ["whitelist", "quarantine", "delete"])
def test_real_and_missing_in_selection(journal_selection, tmp_path, key, monkeypatch):
    live = tmp_path / "live"
    live.write_bytes(b"fixture")
    page, (found, gone) = journal_selection(live, tmp_path / "gone")
    move, delete, allow = Mock(return_value="qid"), Mock(), Mock()
    monkeypatch.setattr("quarantine.quarantine_file", move)
    monkeypatch.setattr("analyzer.fileops.quarantine", move)
    monkeypatch.setattr("quarantine.delete_file", delete)
    monkeypatch.setattr("analyzer.fileops.whitelist_file", allow)
    page.file_actions[key].click()
    if key == "whitelist":
        allow.assert_called_once_with(str(live), record_id=found)
        move.assert_not_called()
    else:
        move.assert_called_once()
        assert str(move.call_args.args[0]) == str(live)
        assert threatlog.get(found)["status"] == (threatlog.DELETED if key == "delete" else threatlog.QUARANTINED)
    if key == "delete":
        delete.assert_called_once_with("qid")
    if key != "quarantine":
        assert "(1)" in QMessageBox.question.call_args.args[2]
    assert threatlog.get(gone)["status"] == threatlog.DISMISSED
    assert "Обработано файлов: 1" in QMessageBox.warning.call_args.args[2]


def test_missing_never_replaces_quarantine_or_access_errors(journal_selection, tmp_path, monkeypatch):
    import ui.protect_journal as page_module
    page, (stored, denied, gone) = journal_selection(tmp_path / "stored", tmp_path / "denied", tmp_path / "gone")
    threatlog.set_status(stored, threatlog.QUARANTINED, "qid")
    check = page_module._absence

    def probe(path):
        if path.endswith("denied"):
            raise PermissionError("нет доступа")
        return check(path)

    monkeypatch.setattr(page_module, "_absence", probe)
    delete = Mock()
    monkeypatch.setattr("quarantine.delete_file", delete)
    QMessageBox.question.return_value = QMessageBox.StandardButton.No
    page.delete_selected()
    delete.assert_not_called()
    assert threatlog.get(gone)["status"] == threatlog.FOUND
    QMessageBox.question.return_value = QMessageBox.StandardButton.Yes
    page.delete_selected()
    delete.assert_called_once_with("qid")
    assert threatlog.get(denied)["status"] == threatlog.FOUND
    assert threatlog.get(gone)["status"] == threatlog.DISMISSED
    text = QMessageBox.warning.call_args.args[2]
    assert "нет доступа" in text and "Файла уже нет" in text


def test_file_changes_while_confirming(journal_selection, tmp_path, monkeypatch):
    present, missing = tmp_path / "present", tmp_path / "missing"
    present.touch()
    page, (first, second) = journal_selection(present, missing)

    def confirm(*_):
        present.unlink()
        missing.touch()
        return QMessageBox.StandardButton.Yes

    QMessageBox.question.side_effect = confirm
    monkeypatch.setattr("analyzer.fileops.whitelist_file", Mock(side_effect=AssertionError))
    page.whitelist_selected()
    assert threatlog.get(first)["status"] == threatlog.DISMISSED
    assert threatlog.get(second)["status"] == threatlog.FOUND
    assert "Файл появился" in QMessageBox.warning.call_args.args[2]


def test_snapshot_table_only_for_differences(app):
    from recovery.assoc_panel import AssocPanel
    panel = AssocPanel()
    assert panel.diff_tree.isHidden()
    panel.set_diffs([SimpleNamespace(ext=".txt", field="Команда", before="A", now="B",
                                     note="", restorable=True)])
    assert not panel.diff_tree.isHidden() and panel.diff_tree.topLevelItemCount() == 1
    panel.set_diffs([])
    assert panel.diff_tree.isHidden()


def test_restore_wizard_uses_windows_elevation_and_handles_cancel(app, monkeypatch):
    import syscmd
    from recovery.window import RecoveryWindow
    launch = Mock()
    monkeypatch.setattr(os, "startfile", launch, raising=False)
    window = SimpleNamespace(statusBar=Mock())
    RecoveryWindow.open_wizard(window)
    launch.assert_called_once_with(syscmd.system_exe("rstrui.exe"), "runas", cwd=syscmd.SYSTEM32)
    error = OSError()
    error.winerror = 1223
    launch.side_effect = error
    RecoveryWindow.open_wizard(window)
    window.statusBar().showMessage.assert_called_once()


def test_file_guards_ignore_legacy_off_switches(monkeypatch):
    keys = ("protect/launch", "protect/stealer", "protect/decoys")
    monkeypatch.setattr(settings, "_secure_data", lambda: dict.fromkeys(keys, False))
    assert all(settings.get(key) for key in keys)
