"""Контроль журнала, неполных результатов и запоздалых ответов вкладок анализатора."""
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from PySide6.QtWidgets import QApplication, QTreeWidgetItem

from analyzer import folderview, unpack
from analyzer.codeview import MODE_HEX
from analyzer.decompview import DecompileTab
from analyzer.window import FileView
from diag import features
from mainwindow.databases import DatabasesMixin
from mainwindow.scans import ScansMixin
from recovery import activity
from scanner import fullscan, pool
from service import toolclient
from ui import scanresult


def test_trim_read_failure_preserves_history():
    activity.record("test", "до сбоя")
    original = activity.EVENTS_FILE.read_bytes()
    with patch.object(Path, "read_bytes", side_effect=OSError("временно недоступен")):
        activity.trim()
    assert activity.EVENTS_FILE.read_bytes() == original


@pytest.mark.parametrize("broken", [b'{"text":"\xd0', b"{", b'{"time":"bad"}', b"null"])
def test_start_after_interrupted_record_preserves_bytes_and_next_event(broken):
    activity.record("test", "первая")
    data = activity.EVENTS_FILE.read_bytes() + broken
    activity.EVENTS_FILE.write_bytes(data)
    activity.trim()
    assert activity.EVENTS_FILE.read_bytes() == data
    DatabasesMixin().start_activity()
    assert activity.EVENTS_FILE.read_bytes().startswith(data + b"\n")
    assert [row["kind"] for row in activity.read_events()] == ["test", "program"]


@pytest.fixture
def app(monkeypatch):
    qt = QApplication.instance() or QApplication([])
    monkeypatch.setattr(features, "begin", Mock())
    monkeypatch.setattr(features, "end_if_active", Mock())
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(folderview, "rules_and_bases", lambda: (None, None, None))
    monkeypatch.setattr(pool, "get_pool", lambda: SimpleNamespace(cores_text=lambda: "тест"))
    return qt


def _read(paths, *args, **kwargs):
    for path in paths:
        name = Path(path).name
        yield path, "hash match" if name == "hit" else None, OSError("сбой") if name == "bad" else None


@pytest.mark.parametrize("names", [("bad",), ("bad", "ok", "hit"), ("ok",)])
def test_folder_combines_nested_results_and_errors(app, tmp_path, monkeypatch, names):
    folder = tmp_path / "inner"
    folder.mkdir()
    for name in names:
        (folder / name).touch()
    monkeypatch.setattr(pool, "check_files", _read)
    view = folderview.FolderView()
    done = Mock()
    view.scan_done.connect(done)
    with patch.object(threading.Thread, "start", lambda thread: thread.run()):
        view.set_folder(str(tmp_path))
    row = view._items[str(folder)].text(4)
    summary = view.summary.text()
    log = activity.read_events()[-1]["text"]
    if "bad" in names:
        assert f"Проверено: {len(names) - 1} из {len(names)}" in row and "ошибок: 1" in row
        assert "Чисто" not in row and not done.called
        for text in (summary, log):
            assert "неполная" in text and "ошибок файлов: 1" in text
            assert ("угроз: 1" in text) == ("hit" in names)
    else:
        assert "Чисто" in row and "Угроз не найдено" in summary and done.called


def test_folder_no_bases_does_not_report_success(app, tmp_path, monkeypatch):
    (tmp_path / "file").touch()
    (tmp_path / "dir").mkdir()
    monkeypatch.setattr(folderview, "rules_and_bases", Mock(side_effect=OSError("сбой")))
    view = folderview.FolderView()
    with patch.object(threading.Thread, "start", lambda thread: thread.run()):
        view.set_folder(str(tmp_path))
    view._on_dir_size(view._request, str(tmp_path / "dir"), 20, 1, True)
    assert all(item.text(4) == "Не проверено" for item in view._items.values())
    for text in (view.summary.text(), activity.read_events()[-1]["text"]):
        assert "Базы не загружены" in text and "Угроз не найдено" not in text


def test_folder_separates_root_file_errors_and_size_skips(app, tmp_path, monkeypatch):
    (tmp_path / "bad").touch()
    folder = tmp_path / "big"
    folder.mkdir()
    (folder / "test").write_bytes(b"12")
    monkeypatch.setattr(folderview, "DIR_LIMIT", 1)
    monkeypatch.setattr(pool, "check_files", _read)
    view = folderview.FolderView()
    with patch.object(threading.Thread, "start", lambda thread: thread.run()):
        view.set_folder(str(tmp_path))
    text = view.summary.text()
    assert "Проверено файлов: 0 из 1" in text and "ошибок файлов: 1" in text
    assert "Пропущено папок" in text and "Угроз не найдено" not in text


def test_inaccessible_subtree_keeps_readable_files(app, tmp_path, monkeypatch):
    folder = tmp_path / "folder"
    denied = folder / "denied"
    denied.mkdir(parents=True)
    (folder / "ok").touch()
    scan = folderview.os.scandir

    def limited(path):
        if Path(path) == denied:
            raise PermissionError
        return scan(path)

    monkeypatch.setattr(pool, "check_files", _read)
    view = folderview.FolderView()
    with (patch.object(folderview.os, "scandir", limited),
          patch.object(threading.Thread, "start", lambda thread: thread.run())):
        view.set_folder(str(tmp_path))
    assert "часть папки недоступна" in view._items[str(folder)].text(4)
    assert "неполная" in view.summary.text() and "1 из 1" in view.summary.text()


def test_full_scan_counts_successes_independently(app, monkeypatch):
    monkeypatch.setattr(toolclient, "available", lambda *_: False)
    monkeypatch.setattr(fullscan, "run_extras", Mock())
    monkeypatch.setattr(fullscan, "walk", lambda *_: ["ok", "bad", "hit"])
    monkeypatch.setattr(pool, "check_stream", _read)
    stats = fullscan.run(["mock"], Mock(), Mock(), threading.Event())
    assert (stats.checked, stats.errors, stats.threats) == (2, 1, 1)
    assert "Ошибок: 1" in scanresult.summary_lines("full", stats)
    assert "Ошибок: 1" in ScansMixin._full_text(stats)
    assert "угроз: 1" in scanresult.verdict(stats)[1]
    assert "неполная" in scanresult.verdict(stats)[1]
    stats.threats = 0
    stats.suspicious = 1
    assert "Угроз нет" not in scanresult.verdict(stats)[1]
    stats.suspicious = 0
    assert scanresult.verdict(stats)[0] != scanresult.OK_COLOR
    stats.errors = 0
    assert scanresult.verdict(stats)[0] == scanresult.OK_COLOR
    assert scanresult.verdict(stats, stopped=True)[0] != scanresult.OK_COLOR
    stats.stage_errors.append("недоступно")
    assert "неполная" in scanresult.verdict(stats)[1]


@pytest.mark.parametrize("cancelled", [True, False])
def test_tree_incomplete_is_not_clean(app, monkeypatch, cancelled):
    tab = DecompileTab()
    root = unpack.Node("root", "root")
    root.add(unpack.Node("child", path="bad"))
    if cancelled:
        tab._cancel.set()
    monkeypatch.setattr(pool, "check_files", Mock(return_value=[]) if cancelled else _read)
    tab._on_unpacked(tab._run, root, unpack.check_tree(root, tab._cancel))
    text = tab.status.text()
    assert "все чистые" not in text and "0 из 1" in text
    assert ("остановлен" if cancelled else "ошибок: 1") in text


@pytest.mark.parametrize("limited", [True, False])
def test_new_file_clears_previous_report_and_hex(app, tmp_path, limited):
    view = FileView()
    view.report = SimpleNamespace(path="A")
    view.general_tree.addTopLevelItem(QTreeWidgetItem(["old", "A"]))
    view.decompile_tab._show("code A", "", "")
    view.code_tab.mode.setCurrentIndex(MODE_HEX)
    view.code_tab.edit.setPlainText("hex A")
    old_request = view.code_tab._request
    path = tmp_path / "B"
    path.touch()
    assert view.load_file(str(path))
    assert view.report is None and not view.general_tree.topLevelItemCount()
    if limited:
        view.on_privileged({"reason": None, "note": "details", "sha256": "0" * 64})
        assert view.general_tree.topLevelItem(0).text(1) == "0" * 64
    else:
        view.on_failed("недоступно")
        assert not view.general_tree.topLevelItemCount()
    view.code_tab.btn_disasm.setEnabled(False)
    view.code_tab._on_done(old_request, "A", "", "")
    assert not view.code_tab.btn_disasm.isEnabled()
    assert not view.code_tab.edit.toPlainText() and not view.decompile_tab.code.toPlainText()
    assert not view.btn_copy.isEnabled()


@pytest.mark.parametrize("late_first", [True, False])
def test_late_code_and_functions_on_switch_and_restart(app, late_first):
    tab = DecompileTab()
    tab.set_file(Path("A"))
    old_request = tab._request
    tab.set_file(Path("B"))
    tab._on_code(old_request, "code A", "", "")
    assert not tab.code.toPlainText()
    old_run = tab._run
    old = unpack.Node("B", "root", path="B", lang="native")
    tab._on_unpacked(old_run, old, {"files": 0})
    old_request = tab._request
    tab.start(force=True)
    assert not tab._items and not tab._analyzed
    current = unpack.Node("new", "root")
    for late in (late_first, not late_first):
        if late:
            tab._on_functions(old_run, old_request, old, [unpack.Node("stale", "function")], "stale")
            tab._on_code(old_request, "stale", "", "")
            tab._on_failed(old_run, "stale")
            tab._on_unpacked(old_run, old, {"files": 0})
        else:
            tab._on_unpacked(tab._run, current, {"files": 0})
            tab._on_functions(tab._run, tab._request, current, [unpack.Node("f", "function")], "current")
            tab._on_code(tab._request, "current", "", "")
    assert tab.tree.topLevelItemCount() == 1 and len(current.children) == 1
    assert not old.children and tab.code.toPlainText() == "current"
    assert "stale" not in tab.status.text()
