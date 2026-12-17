"""Категории исключений и безопасный переход к отмене сетевых запретов."""
from PySide6.QtWidgets import QApplication, QMessageBox

from ui.exclusions_page import ExclusionsPage, TABS, tab_for


def test_exclusion_categories():
    def item(category, key="", title=""):
        return {"category": category, "key": key, "title": title}

    assert tab_for(item("checks", "hosts|HKLM|example")) == "Hosts"
    assert tab_for(item("checks", "other", "hosts: подмена")) == "Hosts"
    assert tab_for(item("checks", "other", "другая находка")) == "Проверка системы"
    assert tab_for(item("network")) == "Мониторинг сети"
    assert tab_for(item("unknown")) == "Прочее"


def test_other_tab_visible_only_with_entries(monkeypatch):
    from ui import exclusions_page as page_module

    app = QApplication.instance() or QApplication([])
    rows = []
    monkeypatch.setattr(page_module.exclusions, "items", lambda: list(rows))
    monkeypatch.setattr(page_module.exclusions, "remove", lambda category, key: rows.clear())
    monkeypatch.setattr(page_module.whitelist, "load_whitelist", lambda: {})
    monkeypatch.setattr(page_module.journal, "read_all", lambda: [])
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)

    page = ExclusionsPage()
    other = TABS.index("Прочее")
    assert not page.tabs.isTabVisible(other)
    assert all(page.tabs.isTabVisible(i) for i in range(page.tabs.count()) if i != other)

    rows.append({"category": "unknown", "key": "test", "title": "Запись",
                 "detail": "", "added": "2026-01-01"})
    page.refresh()
    assert page.tabs.isTabVisible(other)
    page.tabs.setCurrentIndex(other)
    page.tree.topLevelItem(0).setSelected(True)
    page.remove_selected()
    assert not page.tabs.isTabVisible(other)
    assert page.tabs.isTabVisible(page.tabs.currentIndex())
    assert page.tree is page.trees[page.tabs.tabText(page.tabs.currentIndex())]
    assert app is not None


def test_exclusions_tabs_and_removal(monkeypatch):
    from ui import exclusions_page as page_module

    app = QApplication.instance() or QApplication([])
    rows = [
        {"category": "checks", "key": "hosts|test", "title": "hosts: запись",
         "detail": "пример", "added": "2026-01-01"},
        {"category": "autoruns", "key": "start", "title": "Автозапуск",
         "detail": "", "added": "2026-01-01"},
    ]
    whitelist = {"ab" * 32: {"path": r"C:\test\sample.bin", "added_at": "2026-01-01"}}
    actions = [{"id": "block-1", "op": "firewall_remove", "title": "Блокировка",
                "time": "2026-01-01", "undone": False},
               {"id": "old-1", "op": "firewall_remove", "title": "Отменено",
                "time": "2026-01-01", "undone": True}]
    removed = []
    monkeypatch.setattr(page_module.exclusions, "items", lambda: list(rows))
    monkeypatch.setattr(page_module.exclusions, "remove",
                        lambda category, key: removed.append((category, key)))
    monkeypatch.setattr(page_module.whitelist, "load_whitelist", lambda: whitelist.copy())
    monkeypatch.setattr(page_module.whitelist, "remove_from_whitelist",
                        lambda sha: removed.append(("whitelist", sha)))
    monkeypatch.setattr(page_module.journal, "read_all", lambda: actions)
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    page = ExclusionsPage()
    assert tuple(page.tabs.tabText(i) for i in range(page.tabs.count())) == TABS
    assert page.trees["Hosts"].topLevelItemCount() == 1
    assert page.trees["Проверка системы"].topLevelItemCount() == 0
    assert page.trees["Запреты"].topLevelItemCount() == 1
    page.tabs.setCurrentIndex(TABS.index("Белый список"))
    page.tree.topLevelItem(0).setSelected(True)
    page.remove_selected()
    assert removed == [("whitelist", "ab" * 32)]
    page.tabs.setCurrentIndex(TABS.index("Hosts"))
    page.tree.topLevelItem(0).setSelected(True)
    page.remove_selected()
    assert removed[-1] == ("checks", "hosts|test")
    requested = []
    page.action_requested.connect(requested.append)
    page.tabs.setCurrentIndex(TABS.index("Запреты"))
    page.tree.topLevelItem(0).setSelected(True)
    page.remove_selected()
    assert requested == ["block-1"]
    assert len(removed) == 2  # системный запрет здесь не отменяется
    assert app is not None
