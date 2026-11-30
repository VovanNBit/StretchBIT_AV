"""Чтение общей автозагрузки без write-ACL требований, только temp-файлы и Qt-моки."""
import os
from types import SimpleNamespace

import pytest

from service import scopedfs as fs, toolops, toolstartup


@pytest.mark.skipif(os.name != "nt", reason="Windows relative handles")
def test_startup_collection_does_not_require_protected_write_acl(tmp_path, monkeypatch):
    folder = tmp_path / "common"
    folder.mkdir()
    (folder / "desktop.ini").write_bytes(b"ignored")
    (folder / "program.exe").write_bytes(b"harmless fixture")
    (folder / "sample.lnk").write_bytes(b"shortcut fixture")
    (folder / "directory").mkdir()
    monkeypatch.setattr(toolstartup, "root", lambda: folder)
    monkeypatch.setattr(toolops, "_trusted_parent",
                        lambda *a: pytest.fail("Чтение не требует безопасной ACL изменения"))
    monkeypatch.setattr("usbguard.scan.parse_lnk",
                        lambda data: SimpleNamespace(target="example.exe", arguments="--test"))
    rows = toolstartup.collect()
    assert {row.name for row in rows} == {"program.exe", "sample.lnk"}
    link = next(row for row in rows if row.name == "sample.lnk")
    assert link.exe == "example.exe" and link.command == '"example.exe" --test'


@pytest.mark.skipif(os.name != "nt", reason="Windows relative handles")
def test_startup_collection_does_not_follow_reparse_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(toolstartup, "root", lambda: tmp_path)
    monkeypatch.setattr(fs, "entries", lambda *a: iter([
        {"name": "redirect.lnk", "attrs": fs.REPARSE, "size": 0}]))
    monkeypatch.setattr("usbguard.scan.parse_lnk", lambda *a: pytest.fail("Не читать цель ссылки"))
    rows = toolstartup.collect()
    assert len(rows) == 1 and rows[0].flags and not rows[0].exe


@pytest.mark.skipif(os.name != "nt", reason="Windows path semantics")
def test_startup_collection_rejects_remote_root_before_opening(monkeypatch):
    from pathlib import Path
    monkeypatch.setattr(toolstartup, "root", lambda: Path(r"\\server\share\Startup"))
    monkeypatch.setattr(fs, "open_directory", lambda *a: pytest.fail("Не открывать UNC"))
    with pytest.raises(PermissionError, match="локальном"):
        toolstartup.collect()


@pytest.mark.skipif(os.name != "nt", reason="Windows relative handles")
def test_startup_root_opens_every_component_without_reparse(tmp_path, monkeypatch):
    monkeypatch.setattr(toolstartup, "root", lambda: tmp_path)
    original = fs.child
    seen = []
    def child(parent, name, *a, **kw):
        seen.append(name)
        if name.casefold() == tmp_path.name.casefold():
            raise PermissionError("reparse blocked")
        return original(parent, name, *a, **kw)
    monkeypatch.setattr(fs, "child", child)
    with pytest.raises(PermissionError, match="reparse"):
        toolstartup.collect()
    assert seen[-1] == tmp_path.name


def test_autoruns_summary_keeps_notes_readable_in_details(monkeypatch):
    from PySide6.QtWidgets import QApplication
    from autoruns.window import AutorunsWindow
    monkeypatch.setattr("service.toolclient.available", lambda *a: False)
    app = QApplication.instance() or QApplication([])
    window = AutorunsWindow()
    note = "Системное ядро: Общая автозагрузка недоступна: " + "длинный путь " * 100
    window.on_done([note, note])
    assert window.scan_details_btn.isEnabled()
    assert "Примечаний: 1" in window.statusBar().currentMessage()
    assert note not in window.statusBar().currentMessage()
    captured = []
    monkeypatch.setattr("ui.details.show_details", lambda *a: captured.append(a))
    window.show_scan_details()
    assert captured[0][2][1] == ("Примечание 1", note)
    assert app is QApplication.instance()
    window.close()


def test_autoruns_scan_distinguishes_user_and_backend_notes(monkeypatch):
    from PySide6.QtWidgets import QApplication
    from autoruns import window as ui
    from service import toolclient, toolviews
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(toolclient, "available", lambda *a: True)
    monkeypatch.setattr(ui, "collect_all", lambda *a: ([], ["COM-обработчики: 86"]))
    monkeypatch.setattr(toolviews, "autoruns_list", lambda: ([], ["COM-обработчики: 119"]))
    monkeypatch.setattr(ui, "load_all_signatures", lambda *a: set())
    monkeypatch.setattr(ui, "get_rules", lambda *a: None)
    monkeypatch.setattr(ui, "trusted_hashes", lambda: set())
    monkeypatch.setattr(ui.scan_pool, "check_files", lambda *a, **kw: iter(()))
    window = ui.AutorunsWindow()
    window._scan_job()
    assert window._scan_notes == [
        "Окно пользователя: COM-обработчики: 86", "Системное ядро: COM-обработчики: 119"]
    assert app is QApplication.instance()
    window.close()
