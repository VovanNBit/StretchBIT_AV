"""Исключения по источникам: доверенные хэши, находки и сетевые запреты."""
import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QHBoxLayout, QHeaderView, QLabel, QMessageBox, QPushButton,
    QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from recovery import journal
from scanner import exclusions, whitelist

CATEGORY_ROLE = Qt.ItemDataRole.UserRole + 1
KEY_ROLE = Qt.ItemDataRole.UserRole + 2
OTHER_TAB = "Прочее"
TABS = ("Белый список", "Hosts", "Запреты", "Автозапуск", "Проверка системы",
        "Драйверы", "Программы", "Мониторинг сети", OTHER_TAB)
EXCLUSION_TABS = {
    "autoruns": "Автозапуск", "checks": "Проверка системы",
    "drivers": "Драйверы", "programs": "Программы", "network": "Мониторинг сети",
}


def tab_for(item: dict) -> str:
    """Исторические исключения hosts хранятся в общей категории checks."""
    if item["category"] == "checks" and (
            item["key"].lower().startswith("hosts|")
            or "hosts" in item["title"].lower()):
        return "Hosts"
    return EXCLUSION_TABS.get(item["category"], OTHER_TAB)


class ExclusionsPage(QWidget):
    action_requested = Signal(str)  # перейти к записи журнала; откат делает JournalPage

    def __init__(self, show_title: bool = True):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*(16, 12, 16, 12) if show_title else (4, 4, 4, 4))
        if show_title:
            title = QLabel("Исключения")
            title.setStyleSheet("font-size: 20pt; font-weight: 600;")
            layout.addWidget(title)
        hint = QLabel(
            "Выберите источник исключения. Удаление из белого списка возобновляет проверку "
            "файла; удаление исключения возвращает находку при следующей проверке. "
            "Сетевые запреты отменяются в журнале действий.")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.tabs = QTabWidget()
        self.trees: dict[str, QTreeWidget] = {}
        for name in TABS:
            page = QWidget()
            column = QVBoxLayout(page)
            tree = QTreeWidget()
            tree.setHeaderLabels(["Что", "Подробности", "Добавлено"])
            tree.setRootIsDecorated(False)
            tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
            header = tree.header()
            header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            header.setStretchLastSection(False)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            tree.setColumnWidth(0, 320)
            tree.setColumnWidth(2, 155)
            tree.setAlternatingRowColors(True)
            column.addWidget(tree, 1)
            self.trees[name] = tree
            row = QHBoxLayout()
            action = QPushButton("К действию" if name == "Запреты" else "Убрать из исключений")
            action.clicked.connect(self.remove_selected)
            row.addWidget(action)
            if show_title:
                refresh = QPushButton("Обновить")
                refresh.clicked.connect(self.refresh)
                row.addWidget(refresh)
            row.addStretch()
            column.addLayout(row)
            self.tabs.addTab(page, name)
        layout.addWidget(self.tabs, 1)
        self.tabs.currentChanged.connect(lambda _: self._sync_tree())
        self._sync_tree()
        self.refresh()

    def _sync_tree(self) -> None:
        self.tree = self.trees[self.tabs.tabText(self.tabs.currentIndex())]

    def refresh(self) -> None:
        for tree in self.trees.values():
            tree.clear()
        for sha, info in whitelist.load_whitelist().items():
            row = QTreeWidgetItem([os.path.basename(info.get("path", "")) or sha,
                                   f"{info.get('path', '')}\nSHA-256: {sha}",
                                   info.get("added_at", "").replace("T", " ")])
            row.setData(0, KEY_ROLE, sha)
            self.trees["Белый список"].addTopLevelItem(row)
        for item in exclusions.items():
            row = QTreeWidgetItem([item["title"], item["detail"],
                                   item["added"].replace("T", " ")])
            row.setData(0, CATEGORY_ROLE, item["category"])
            row.setData(0, KEY_ROLE, item["key"])
            for col in range(3):
                row.setToolTip(col, item["detail"] or item["title"])
            if not item.get("editable", True):
                row.setText(0, f"{item['title']} (только чтение)")
                row.setFlags(row.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            self.trees[tab_for(item)].addTopLevelItem(row)
        self.tabs.setTabVisible(TABS.index(OTHER_TAB), self.trees[OTHER_TAB].topLevelItemCount() > 0)
        for record in reversed(journal.read_all()):
            if record.get("op") != "firewall_remove" or record.get("undone") or record.get("notice"):
                continue
            row = QTreeWidgetItem([record["title"], "Отмена через журнал действий",
                                   record.get("time", "").replace("T", " ")])
            row.setData(0, KEY_ROLE, record["id"])
            self.trees["Запреты"].addTopLevelItem(row)

    def remove_selected(self) -> None:
        selected = self.tree.selectedItems()
        if not selected:
            QMessageBox.information(self, "Исключения", "Сначала выберите строку в списке")
            return
        tab = self.tabs.tabText(self.tabs.currentIndex())
        if tab == "Запреты":
            # Не обходить проверку подписи и маршрутизацию системного отката JournalPage.
            if len(selected) != 1:
                QMessageBox.information(self, "Исключения",
                                        "Для отмены запрета выберите одну запись")
                return
            self.action_requested.emit(selected[0].data(0, KEY_ROLE))
            return
        lines = "\n".join(f"• {item.text(0)}" for item in selected[:10])
        if len(selected) > 10:
            lines += f"\n...и ещё {len(selected) - 10}"
        message = (f"Убрать из белого списка ({len(selected)})?\n\n{lines}\n\n"
                   "Эти файлы снова будут проверяться." if tab == "Белый список" else
                   f"Убрать из исключений ({len(selected)})?\n\n{lines}\n\n"
                   "При следующей проверке находки снова будут показаны.")
        if QMessageBox.question(self, "Исключения", message) != QMessageBox.StandardButton.Yes:
            return
        try:
            for item in selected:
                if tab == "Белый список":
                    whitelist.remove_from_whitelist(item.data(0, KEY_ROLE))
                else:
                    exclusions.remove(item.data(0, CATEGORY_ROLE), item.data(0, KEY_ROLE))
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Исключения", str(error))
        self.refresh()
