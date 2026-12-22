"""Контракты главного окна после переноса констант к их потребителям."""
import ast
from pathlib import Path

from mainwindow.network import NetworkMixin
from mainwindow.tools import ToolsMixin


def test_tool_constants_are_owned_by_tools_mixin():
    assert ToolsMixin.TAB_TOOLS == {
        0: "btnRestorePoint", 1: "btnSfcDism", 2: "btnSystemChecks"}
    assert ToolsMixin.TOOL_BUTTONS == {
        "link": "btnLinkCheck", "password": "btnPasswordLeak", "drivers": "btnDrivers",
        "extensions": "btnExtensions", "vpn": "btnVpn"}


def test_recovery_center_uses_inherited_tab_permissions(monkeypatch):
    monkeypatch.setattr("mainwindow.tools.access.allowed", lambda name: name == "btnSfcDism")

    class Window(ToolsMixin):
        def __init__(self):
            self.opened = []
        def open_recovery(self, tab=0, action=None):
            self.opened.append(tab)
    window = Window()
    window.open_recovery_center()
    assert window.opened == [1]


def test_network_columns_are_owned_by_network_mixin():
    assert NetworkMixin.NET_COLUMNS == [
        ("Время", 70), ("Уровень", 100), ("Процесс", 130), ("PID", 60),
        ("Адрес", 160), ("Правило", 80), ("Подробности", 420)]


def test_main_window_inherits_constants_without_redeclaring_them():
    source = (Path(__file__).resolve().parent.parent / "gui.py").read_text(encoding="utf-8")
    window = next(node for node in ast.parse(source).body
                  if isinstance(node, ast.ClassDef) and node.name == "MainWindow")
    bases = {node.id for node in window.bases if isinstance(node, ast.Name)}
    assert {"ToolsMixin", "NetworkMixin"} <= bases
    assignments = {target.id for node in window.body if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
    assert not assignments & {"TAB_TOOLS", "TOOL_BUTTONS", "NET_COLUMNS"}
    assert not any(isinstance(node, ast.FunctionDef) and
                   node.name == "_on_debug_password_changed" for node in window.body)


def test_tools_have_no_obsolete_session_window_hop():
    import inspect
    source = inspect.getsource(ToolsMixin)
    assert "_open_session_tool" not in source


def test_protection_page_uses_qt_layout_without_empty_callbacks():
    from ui.protection_page import ProtectionPage
    assert not {"refit", "showEvent", "resizeEvent"} & vars(ProtectionPage).keys()
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    page = ProtectionPage()
    page.set_running(True)
    page.resize(800, 600)
    page.show()
    app.processEvents()
    page.set_running(False)
    assert page.hero_title.text() == "Защита выключена"
    page.close()


def test_handler_docstrings_are_attached_to_functions():
    root = Path(__file__).resolve().parent.parent
    for filename, function in (
            ("mainwindow/tools.py", "open_analyzer"),
            ("mainwindow/databases.py", "update_databases"),
            ("mainwindow/scans.py", "toggle_full_scan"),
            ("processmanager/memscan.py", "reset_cache")):
        tree = ast.parse((root / filename).read_text(encoding="utf-8"))
        node = next(node for node in ast.walk(tree)
                    if isinstance(node, ast.FunctionDef) and node.name == function)
        assert ast.get_docstring(node)
