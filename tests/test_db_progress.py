"""Шкала обновления баз на главной: доля готовности updater.update_all и карточка."""
import pytest
from PySide6.QtWidgets import QApplication

import updater


@pytest.fixture
def qapp():
    return QApplication.instance() or QApplication([])


def test_update_all_fraction_grows_to_one(monkeypatch):
    for name in ("update_ips", "update_domains", "update_drivers", "update_hashes",
                 "update_threatfox"):
        monkeypatch.setattr(updater, name, lambda: True)

    def rules(part=None):
        for i in range(4):
            part(i / 4)
        return True

    def virusshare(progress=None, part=None):
        for i in range(10):
            part(i / 10)
        return True
    monkeypatch.setattr(updater, "update_rules", rules)
    monkeypatch.setattr(updater, "update_virusshare", virusshare)
    values = []
    assert updater.update_all(fraction=values.append)
    assert values == sorted(values)               # шкала не прыгает назад
    assert values[0] == 0.0 and values[-1] == 1.0
    assert len(set(values)) > 15                  # внутри правил и VirusShare — по частям


def test_update_all_failing_step_still_moves(monkeypatch):
    def broken():
        raise OSError("нет сети")
    for name in ("update_ips", "update_domains", "update_drivers", "update_hashes",
                 "update_threatfox"):
        monkeypatch.setattr(updater, name, broken)
    monkeypatch.setattr(updater, "update_rules", lambda part=None: False)
    monkeypatch.setattr(updater, "update_virusshare", lambda progress=None, part=None: False)
    values = []
    assert not updater.update_all(fraction=values.append)
    assert values[-1] == 1.0


def test_update_all_partial_and_full(monkeypatch):
    """update_all различает: всё скачалось (True) и часть не удалась ("partial")."""
    for name in ("update_ips", "update_domains", "update_drivers", "update_hashes",
                 "update_threatfox"):
        monkeypatch.setattr(updater, name, lambda: True)
    monkeypatch.setattr(updater, "update_virusshare", lambda progress=None, part=None: True)
    monkeypatch.setattr(updater, "update_rules", lambda part=None: True)
    assert updater.update_all() is True
    monkeypatch.setattr(updater, "update_rules", lambda part=None: False)  # один шаг не удался
    assert updater.update_all() == "partial"
    monkeypatch.setattr(updater, "update_rules", lambda part=None: True)
    monkeypatch.setattr(updater, "update_virusshare", lambda progress=None, part=None: "partial")
    assert updater.update_all() == "partial"


def test_dashboard_card(qapp):
    from ui.pages import DashboardPage
    page = DashboardPage()
    info = {"protection": True, "network": True, "quarantine": 0, "whitelist": 0,
            "last_scan": "", "db_updated": 0, "db_updating": True, "db_progress": 0.4,
            "events": []}
    page.refresh(info)
    label = page.labels["databases"]
    assert not page.db_bar.isHidden() and page.db_bar.value() == 400
    assert not page.btn_update.isEnabled()          # во время обновления кнопка неактивна
    first = label.text()
    page._tick_db_dots()
    page._tick_db_dots()
    texts = {first, label.text()}
    assert all(t.startswith("Обновляются") for t in texts) and len(texts) == 2
    page.set_db_progress(0.75)
    assert page.db_bar.value() == 750
    page.refresh(dict(info, db_updating=False, db_updated=1_800_000_000))
    assert page.db_bar.isHidden() and not page._db_timer.isActive()
    assert label.text().startswith("обновлены")
    assert page.btn_update.isEnabled()
    page.refresh(dict(info, db_updating=False, db_updated=1_800_000_000, db_partial=True))
    assert label.text().startswith("обновлены частично")
    page.refresh(dict(info, db_updating=False, db_updated=1_800_000_001, db_partial=False))
    assert "частично" not in label.text()


def test_dashboard_disconnected_then_back_online(qapp):
    from ui.pages import DashboardPage
    page = DashboardPage()
    info = dict(protection=True, network=True, quarantine=0, whitelist=0, last_scan="",
                db_updating=False, db_updated=0, backend_offline=True)
    page.refresh(info)
    assert page.hero.title.text() == "Нет связи с ядром"
    assert not page.btn_update.isEnabled() and page.labels["protection"].text() == "Включена"
    page.refresh(dict(info, remote_monitor=True))
    assert page.labels["protection"].text() == "Нет данных"
    page.refresh(dict(info, backend_offline=False))
    assert page.btn_update.isEnabled() and page.labels["protection"].text() == "Включена"
    assert page.hero.title.text() == "Компьютер под защитой"


def test_disconnected_gui_skips_local_database_writes(monkeypatch):
    from unittest.mock import Mock
    from mainwindow.databases import DatabasesMixin
    win = DatabasesMixin()
    win._backend_offline = True
    win.statusBar = Mock()
    win.service = None
    win._updating = False
    win.update_databases = Mock()
    can_write = Mock(return_value=True)
    monkeypatch.setattr(updater, "can_update", can_write)
    win.auto_update_check()
    win.update_databases_manual()
    can_write.assert_not_called()
    win.update_databases.assert_not_called()
    win.statusBar.return_value.showMessage.assert_called_once()


def test_link_loss_refreshes_even_without_a_database_job():
    from unittest.mock import Mock
    from mainwindow.protection import ProtectionMixin
    win = ProtectionMixin()
    win._service_db_progress = None
    win._protect_line = Mock()
    win.refresh_dashboard = Mock()
    win._sync_service_state_async = Mock()
    win._on_service_event({"kind": "link", "text": "down"})
    assert win._backend_offline
    win.refresh_dashboard.assert_called_once()
    win._on_service_event({"kind": "link", "text": "up"})
    assert not win._backend_offline
    win._sync_service_state_async.assert_called_once()


def test_debug_page_clears_previous_details(qapp):
    from ui.pages import DebugPage
    page = DebugPage(None)
    page.refresh(140, 50, 25, 4, 1_798_482_065, partial=True, issues=["YARA (one)", "C2 (two)"])
    assert "Частично" in page.lbl_updated.text()
    assert "YARA (one)" in page.feed_hint.text() and "C2 (two)" in page.feed_hint.text()
    page.refresh(140, 50, 25, updating=True)
    assert "YARA (one)" not in page.feed_hint.text()
    page.refresh(200, 80, 31, 8, 1_798_482_066)
    assert "12" in page.feed_hint.text() and "4" in page.feed_hint.text()
    assert page.lbl_updated.text().startswith("Обновлено")


def test_late_counter_result_cannot_replace_refreshed_bases():
    from unittest.mock import Mock
    from mainwindow.databases import DatabasesMixin
    page = DatabasesMixin()
    page._db_generation = 2
    page._db_stats = None
    page._db_counting = True
    page._database_stats = Mock()
    page.refresh_dashboard = Mock()
    page._on_db_stats((1, {"hashes": 1}))
    assert page._db_stats is None and not page._db_counting
    page._database_stats.assert_called_once()
    page._on_db_stats((2, {"hashes": 2}))
    assert page._db_stats == {"hashes": 2}
    page.refresh_dashboard.assert_called_once()


def test_explicit_and_system_caption_colors():
    from ui import theme
    for name in theme.SPECS:
        spec = theme.SPECS[name]
        expected = tuple(int.from_bytes(bytes.fromhex(c[1:]), "little") for c in (spec.window, spec.text))
        assert theme._caption_colors(name) == expected
    assert theme._caption_colors("system") == (0xFFFFFFFF, 0xFFFFFFFF)


def test_missing_sources_and_offline_controls(qapp, monkeypatch):
    from unittest.mock import Mock
    from diag import core_status
    from ui.diagnostic_status import DiagnosticStatus

    monkeypatch.setattr(core_status, "inspect_async", Mock())
    window = Mock(service=None, _backend_offline=True)
    view = DiagnosticStatus(window)
    sources = {"feeds": {"virusshare": {"result": "partial", "reason": "timeout", "items": 32, "total": 50}}}
    try:
        view.display(sources, False, True)
        view.toggle.click()
        assert not view.resume.isEnabled() and not view.update_all.isEnabled()
        assert view.table.item(0, 2).text() == "32/50" and "Таймаут" in view.table.item(0, 4).text()
        view.reconnect.click()
        window._backend_link.probe.assert_called_once()
        window._backend_offline = False
        view.display(sources, False, False)
        view.resume.click()
        window.update_databases_manual.assert_called_once_with(True)
        view.display({}, False, False)
        assert not view.resume.isEnabled() and view.table.item(0, 4).text() == "—"
    finally:
        view.close()
        view.deleteLater()
