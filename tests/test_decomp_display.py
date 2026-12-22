"""Регрессии отображения на синтетических данных, без чтения памяти процессов."""
import os
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QTabWidget, QTextBrowser

from analyzer.decompview import DecompileTab, LEVEL_COLORS, OVERLAP_WARNING
from analyzer.unpack import Node
from processmanager import memview


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def tab(app):
    widget = DecompileTab()
    widget.show()
    yield widget
    widget.dispose()
    widget.close()


def test_self_notice_clears_code_and_does_not_block_next_file(tab):
    from analyzer import unpack
    tab._show("previous", "c", "")
    tab._on_unpacked(tab._run, Node("StretchBIT.exe", "self", note=unpack.SELF_NOTICE), {"files": 0})
    assert tab.self_notice.isVisible() and not tab.code.toPlainText()
    assert not tab.btn_run.isEnabled() and not tab.btn_export.isVisible()
    assert not tab.btn_export_all.isVisible() and not tab._export_text
    tab.start(force=True)
    assert tab.self_notice.isVisible()
    tab.hide()
    tab.set_file(Path("other.exe"))
    assert not tab.code.isHidden() and tab.self_notice.isHidden() and tab.btn_run.isEnabled()


def test_single_column_and_independent_properties(tab, app):
    assert tab.tree.columnCount() == 1
    assert tab.tree.headerItem().text(0) == "Что это"
    first, second = [tab._add(None, Node("main", size=110, level=level))
                     for level in ("suspicious", "")]
    for item in (first, first, second):
        tab.tree.itemDoubleClicked.emit(item, 0)
    app.processEvents()
    assert len([d for d in tab.findChildren(QDialog) if d.isVisible()]) == 2
    dialog = tab._properties[id(tab._node(first))]
    tabs = dialog.findChild(QTabWidget)
    assert [tabs.tabText(i) for i in range(2)] == ["Свойства", "Проверка"]
    assert "110 байт" in tabs.widget(0).toPlainText()
    tabs.setCurrentIndex(1)
    assert "Подозрительно" in tabs.currentWidget().toPlainText()
    dialog.showMinimized()
    tab._details(first)
    assert not dialog.isMinimized() and tabs.currentIndex() == 1
    dialog.close()
    assert len(tab._properties) == 1
    tab._details(first)
    assert len(tab._properties) == 2
    tab.set_file(None)
    assert not tab._properties


@pytest.mark.parametrize("level", ["", "clean", "suspicious", "threat", "error"])
def test_check_colours_and_no_inherited_clean_status(tab, level):
    parent = Node("File", level=level, verdict="A<B>" if level == "error" else "")
    parent.add(Node("func", "function"))
    row = tab._add(None, parent)
    if level in LEVEL_COLORS:
        assert row.background(0).color() == QColor(*LEVEL_COLORS[level])
    else:
        assert row.background(0).style() == Qt.BrushStyle.NoBrush
    assert row.child(0).background(0).style() == Qt.BrushStyle.NoBrush
    tab._details(row)
    result = tab.findChild(QTabWidget).widget(1)
    assert isinstance(result, QTextBrowser)
    if level == "error":
        assert "A<B>" in result.toPlainText()
    if not level:
        assert "Без проверки" in result.toPlainText()


def test_five_warnings_per_series_and_lossless_export(tab, tmp_path, monkeypatch):
    lines = [OVERLAP_WARNING + f"var_{i:x}h" for i in range(1018)]
    other = "// WARNING: Control flow encountered bad instruction data"
    text = "\n".join([*lines, other, *lines[:6], "return 1;"])
    tab._show(text, "c", "")
    doc = tab.code.document()
    visible = lambda i: doc.findBlockByNumber(i).isVisible()
    assert all(visible(i) for i in [0, 4, 1018, 1019, 1023, 1025])
    assert not any(visible(i) for i in [5, 1017, 1024])
    assert tab.code.toPlainText() == text
    tab.btn_overlaps.click()
    assert visible(5) and visible(1017) and visible(1024)
    tab.btn_overlaps.click()
    path = tmp_path / "listing.c"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(path), ""))
    tab._export()
    assert path.read_text(encoding="utf-8") == text
    tab._show("\n".join(lines[:5]), "c", "")
    assert tab.btn_overlaps.isHidden() and tab.code.document().lastBlock().isVisible()


def test_memory_row_background_is_actually_painted(app, monkeypatch):
    monkeypatch.setattr(memview.InjectionScanDialog, "_job", lambda self: None)
    dialog = memview.InjectionScanDialog()
    levels = ["check", "suspicious"]
    for i, level in enumerate(levels):
        region = SimpleNamespace(level=level, executable=False, reasons=["RWX"])
        report = SimpleNamespace(name="sample", pid=42+i, error="", regions=[region])
        dialog._on_progress(i+1, 2, report)
    dialog._on_finished()
    dialog.show()
    app.processEvents()
    tree = dialog.tree
    tree.clearSelection()
    image = tree.viewport().grab().toImage()
    for i in range(2):
        item = tree.topLevelItem(i)
        rect = tree.visualItemRect(item)
        ratio = image.devicePixelRatio()
        point = image.pixelColor(round((tree.columnWidth(0) - 25) * ratio), round(rect.center().y() * ratio))
        assert point == item.background(0).color()
        assert point != item.foreground(0).color()
    dialog.close()
