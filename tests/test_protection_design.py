"""Компоновка и фильтры защиты: только QWidget и подготовленные строки, без сканирования."""
import os
from pathlib import Path

import pytest
from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QListWidgetItem

from ui.protection_page import ProtectionPage, SCANNED_ROLE
from ui.theme import SPECS, build_palette


@pytest.fixture
def app():
    app = QApplication.instance() or QApplication([])
    previous_font, previous_palette = app.font(), app.palette()
    font = Path(os.environ.get("WINDIR", "")) / "Fonts" / "segoeui.ttf"
    if font.is_file():
        key = QFontDatabase.addApplicationFont(str(font))
        family = QFontDatabase.applicationFontFamilies(key)
        if family:
            app.setFont(QFont(family[0], 9))
    yield app
    app.setFont(previous_font)
    app.setPalette(previous_palette)


def test_log_filter_hides_only_explicit_ok_and_keeps_actions_and_data(app):
    page = ProtectionPage()
    clean = QListWidgetItem("OK: C:\\docs\\readme.txt")
    clean.setData(SCANNED_ROLE, True)
    clean.setData(Qt.ItemDataRole.UserRole, r"C:\docs\readme.txt")
    warning = QListWidgetItem("Проверить: C:\\docs\\OK-example.url")
    warning.setToolTip("Полное имя правила: Example_Rule")
    page.protect_log.addItem(clean)
    page.protect_log.addItem(warning)
    clean.setSelected(True)
    page.show_ok.setChecked(False)
    assert clean.isHidden() and not clean.isSelected()
    assert not warning.isHidden()
    assert page.protect_log.count() == 2  # фильтр ничего не удаляет
    assert page.log_count.text() == "Показано 1 из 2"
    page.log_search.setText("EXAMPLE_RULE")
    assert not warning.isHidden()
    page.log_search.setText("нет такого сообщения")
    assert warning.isHidden() and page.log_count.text() == "Показано 0 из 2"
    page.log_search.clear()
    page.show_ok.setChecked(True)
    assert not clean.isHidden() and not warning.isHidden()
    assert clean.data(Qt.ItemDataRole.UserRole) == r"C:\docs\readme.txt"


def test_filters_apply_to_new_rows_counts_survive_cap_removal_and_clear(app):
    page = ProtectionPage()
    page.show_ok.setChecked(False)
    clean = QListWidgetItem("OK: readme.txt")
    clean.setData(SCANNED_ROLE, True)
    page.protect_log.addItem(clean)
    page.protect_log.addItem("Проверить: example.url")
    assert clean.isHidden()
    assert page.log_count.text() == "Показано 1 из 2"
    removed = page.protect_log.takeItem(0)
    assert removed is clean
    assert page.log_count.text() == "Событий: 1"
    page.clear_log_btn.click()
    assert page.protect_log.count() == 0 and page.log_count.text() == "Событий: 0"


def test_folder_counts_details_and_journal_navigation(app):
    page = ProtectionPage()
    assert page.folder_count.text() == "0 папок"
    page.watch_list.addItem(r"C:\Downloads")
    assert page.folder_count.text() == "1 папка"
    page.watch_list.addItem(r"C:\Documents")
    assert page.folder_count.text() == "2 папки"
    page.watch_list.clear()
    assert page.folder_count.text() == "0 папок"
    assert page.scan_details.isHidden()
    page.details_btn.click()
    assert not page.scan_details.isHidden()
    assert page.details_btn.arrowType() == Qt.ArrowType.DownArrow
    page.details_btn.click()
    assert page.scan_details.isHidden()
    opened = []
    page.open_journal.connect(lambda: opened.append(True))
    page.journal_btn.click()
    assert opened == [True]


def test_live_monitor_marks_ok_without_marking_warnings(app):
    from types import SimpleNamespace
    from mainwindow.protection import ProtectionMixin
    items = []
    window = SimpleNamespace(add_protect_item=lambda item, **kwargs: items.append(item))
    ProtectionMixin.on_monitor_event(window, "scanned", r"OK: C:\Documents\readme.txt")
    ProtectionMixin.on_monitor_event(window, "error", "Не удалось прочитать файл")
    assert items[0].data(SCANNED_ROLE) is True
    assert not items[1].data(SCANNED_ROLE)


def test_search_does_not_match_generic_action_help(app):
    page = ProtectionPage()
    item = QListWidgetItem("OK: readme.txt")
    item.setToolTip("Правый клик: в карантин, открыть в сканере")
    page.protect_log.addItem(item)
    assert item.toolTip().startswith(item.text())
    page.log_search.setText("карантин")
    assert item.isHidden()


@pytest.mark.parametrize("theme", ["night", "light"])
def test_compact_layout_preserves_log_and_controls(app, theme):
    app.setPalette(build_palette(SPECS[theme]))
    page = ProtectionPage()
    page.full_drive.addItem("C: (локальный диск)", ["C:\\"])
    page.watch_list.addItem(r"C:\Users\User\Downloads")
    page.resize(800, 720)
    page.show()
    app.processEvents()
    assert page.width() == 800
    assert page.height() <= 720
    assert page.watch_list.height() <= 84
    assert page.protect_log.height() >= 120
    log_bottom = page.protect_log.mapTo(page.events_card, page.protect_log.rect().bottomLeft()).y()
    footer_top = page.journal_btn.mapTo(page.events_card, page.journal_btn.rect().topLeft()).y()
    assert log_bottom < footer_top  # подпись и кнопка не перекрывают последнюю строку
    page.set_running(True)
    assert page.protect_btn.text() == "Выключить защиту"
    page.set_running(False)
    assert page.hero_title.text() == "Защита выключена"
    assert not page.protect_btn.isHidden()
    # Уничтожение модели не должно вызывать слоты с уже удалёнными списками.
    page.deleteLater()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
