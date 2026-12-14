"""Вкладка «Журнал защиты» страницы «Журнал»: найденное и его состояние (recovery/threatlog).

Уровень «угроза» (хэш в базе или сильное правило YARA) автокарантинится сразу (процесс
завершается); «подозрительное» (эвристика, слабые YARA, PUA/HackTool, уязвимые драйверы,
расширения) остаётся на месте со статусом «Найдено», и решение за пользователем: в карантин,
удалить, разобрать или убрать из списка. Файлы в карантине (в том числе положенные туда из
автозапуска и сканера) — здесь же: восстановить
(хэш уходит в белый список; отмена в «Действиях» убирает его оттуда) или удалить навсегда.
Файл на месте можно добавить в белый список напрямую, без помещения в карантин.
"""
import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox, QHBoxLayout, QLabel, QMenu, QMessageBox, QPushButton, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from recovery import threatlog
from ui.widgets import make_tree

ID_ROLE = Qt.ItemDataRole.UserRole + 1
COLORS = {"threat": "#d9534f", "suspicious": "#d68910"}
KIND_TEXT = {"threat": "Угроза", "check": "Проверить", "tool": "Инструмент"}


def finding_kind(record: dict) -> str:
    from scanner.engine import reason_kind
    # Старые записи остаются читаемыми. Отображение не разрешает никаких операций.
    return reason_kind(record["text"], record["level"])


SHOWN_TEXT = 300   # символов «Что найдено» в строке таблицы
TIP_TEXT = 1500    # в подсказке


class ProtectJournalPage(QWidget):
    changed = Signal()            # карантин, белый список или журнал действий изменились
    analyze = Signal(str)         # открыть файл в сканере
    false_positive = Signal(str)  # разобрать срабатывание (режим отладки)

    def __init__(self):
        super().__init__()
        self.debug_mode = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        hint = QLabel(
            "Всё, что нашла защита и проверки дисков. Сильные угрозы защита изолирует "
            "автоматически. Для файла на месте можно выбрать «Разрешить» без карантина "
            "(несколько строк — с Ctrl или Shift). Восстановленный файл также попадает в белый список; отменить это "
            "можно во вкладке «Действия». Двойной щелчок — описание.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.tree = make_tree(["Время", "Файл", "Что найдено", "Источник", "Состояние", "Оценка"],
                              [140, 260, 380, 130, 160, 110])
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(lambda item, col: self.describe(item))
        layout.addWidget(self.tree, 1)

        row = QHBoxLayout()
        for text, handler in (("В карантин", self.quarantine_selected),
                              ("Разрешить", self.whitelist_selected),
                              ("Удалить", self.delete_selected),
                              ("Восстановить из карантина", self.restore_selected),
                              ("Убрать из списка", self.dismiss_selected),
                              ("Обновить", self.refresh)):
            button = QPushButton(text)
            button.clicked.connect(lambda checked=False, h=handler: h())
            row.addWidget(button)
        self.history_cb = QCheckBox("Показывать завершённые")
        self.history_cb.setToolTip("Удалённые, восстановленные, добавленные в белый список и убранные")
        self.history_cb.toggled.connect(lambda _: self.refresh())
        row.addWidget(self.history_cb)
        row.addStretch()
        layout.addLayout(row)
        self.refresh()

    # ---------- список ----------
    def refresh(self) -> None:
        self.tree.clear()
        for r in threatlog.merged(self.history_cb.isChecked()):
            path = r.get("path") or ""
            name = os.path.basename(path) if path else "—"
            count = f" (×{r['count']})" if r.get("count", 1) > 1 else ""
            # в таблице — начало текста: у кэша правил YARA в нём были сотни имён правил
            # (десятки тысяч символов), и прокрутка журнала дёргалась — Qt заново мерил и
            # обрезал такую строку при каждой перерисовке. Полный текст — в «Описании»
            text = r["text"] if len(r["text"]) <= SHOWN_TEXT else (
                r["text"][:SHOWN_TEXT].rstrip(", ") + "…")
            item = QTreeWidgetItem([r["time"].replace("T", " "), name, text + count,
                                    r.get("source", ""),
                                    threatlog.STATUS_TEXT.get(r["status"], r["status"]),
                                    KIND_TEXT.get(finding_kind(r), "Проверить")])
            item.setData(0, ID_ROLE, r["id"])
            item.setToolTip(1, path)
            item.setToolTip(2, r["text"][:TIP_TEXT])
            if r["status"] in threatlog.OPEN:
                color = COLORS["threat" if finding_kind(r) == "threat" else "suspicious"]
                item.setForeground(2, QBrush(QColor(color)))
                item.setForeground(5, item.foreground(2))
            else:
                for col in range(6):
                    item.setForeground(col, QBrush(QColor("gray")))
            self.tree.addTopLevelItem(item)

    def _selected(self) -> list[dict]:
        ids = [it.data(0, ID_ROLE) for it in self.tree.selectedItems()]
        records = {r["id"]: r for r in threatlog.merged(True)}
        return [records[i] for i in ids if i in records]

    def _menu(self, pos) -> None:
        records = self._selected()
        if not records:
            return
        first = records[0]
        path = first.get("path") or ""
        found = [r for r in records if r["status"] == threatlog.FOUND and threatlog.exists(r["path"])]
        quarantined = [r for r in records if r["status"] == threatlog.QUARANTINED]
        menu = QMenu(self)
        menu.addAction("Описание", lambda: self.describe(self.tree.currentItem()))
        menu.addSeparator()
        n = lambda items: f" ({len(items)})" if len(items) > 1 else ""  # noqa: E731
        menu.addAction("В карантин" + n(found), self.quarantine_selected).setEnabled(bool(found))
        menu.addAction("Разрешить" + n(found),
                       self.whitelist_selected).setEnabled(bool(found))
        menu.addAction("Удалить" + n(found + quarantined),
                       self.delete_selected).setEnabled(bool(found or quarantined))
        menu.addAction("Восстановить из карантина" + n(quarantined),
                       self.restore_selected).setEnabled(bool(quarantined))
        menu.addAction("Убрать из списка", self.dismiss_selected)
        menu.addSeparator()
        on_disk = threatlog.exists(path)
        menu.addAction("Открыть в сканере", lambda: self.analyze.emit(path)).setEnabled(on_disk)
        from analyzer import fileops
        menu.addAction("Показать в проводнике",
                       lambda: fileops.show_in_explorer(path)).setEnabled(on_disk)
        from diag import edition
        if self.debug_mode and edition.is_test():  # разбор ложных — только в тестовой версии
            menu.addAction("Разобрать срабатывание (ложное?)",
                           lambda: self.false_positive.emit(path)).setEnabled(on_disk)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def describe(self, item) -> None:
        if item is None:
            return
        r = threatlog.get(item.data(0, ID_ROLE))
        if r is None:
            return
        from ui.details import show_details
        path = r.get("path") or ""
        rows = [("Файл", path), ("Что найдено", r["text"]),
                 ("Оценка", KIND_TEXT.get(finding_kind(r), "Проверить")),
                ("Источник", r.get("source", "")),
                ("Состояние", threatlog.STATUS_TEXT.get(r["status"], r["status"])),
                ("Найдено впервые", (r.get("first") or r["time"]).replace("T", " ")),
                ("Последний раз", r["time"].replace("T", " ")),
                ("Сколько раз", str(r.get("count", 1))),
                ("Файл на месте", "да" if threatlog.exists(path) else "нет"),
                ("SHA-256", r.get("sha256", "")), ("Подпись", r.get("signature", "")),
                ("ID в карантине", r.get("qid", ""))]
        actions = []

        def then_close(action):
            def run(d):
                action([r])
                d.accept()
            return run

        if r["status"] == threatlog.FOUND and threatlog.exists(path):
            actions.append(("В карантин", then_close(self._quarantine)))
            actions.append(("Разрешить", then_close(self._whitelist)))
        if r["status"] == threatlog.QUARANTINED:
            actions.append(("Восстановить", then_close(self._restore)))
        if r["status"] in threatlog.OPEN:
            actions.append(("Удалить", then_close(self._delete)))
        if threatlog.exists(path):
            actions.append(("Открыть в сканере", lambda d: self.analyze.emit(path)))
        if r.get("story"):
            from processmanager import story
            actions.append(("Что делал процесс", lambda d: story.show(d, r.get("pid", 0),
                                                                     r["story"])))
        show_details(self, "Журнал защиты: описание", rows, actions)

    # ---------- действия ----------
    def _done(self, title: str, ok: int, failed: list[str]) -> None:
        self.refresh()
        self.changed.emit()
        if failed:
            QMessageBox.warning(self, title, f"Готово: {ok}. Не удалось: {len(failed)}\n\n"
                                + "\n".join(failed[:10]))

    def quarantine_selected(self) -> None:
        records = [r for r in self._selected()
                   if r["status"] == threatlog.FOUND and threatlog.exists(r["path"])]
        if records:
            self._quarantine(records)

    def whitelist_selected(self) -> None:
        records = [r for r in self._selected()
                   if r["status"] == threatlog.FOUND and threatlog.exists(r["path"])]
        if not records:
            QMessageBox.information(self, "Белый список", "Выберите найденные файлы на месте")
            return
        self._whitelist(records)

    def _whitelist(self, records: list[dict]) -> None:
        answer = QMessageBox.question(
            self, "Белый список",
            f"Доверять текущему содержимому выбранных файлов ({len(records)}) без карантина?\n\n"
            "Их SHA-256 будет добавлен в белый список: файловый сканер перестанет считать "
            "это содержимое угрозой. Если файл вредоносный, это ослабит защиту. "
            "Изменённое содержимое не исключается. Отмена — во вкладке «Действия».",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        from analyzer import fileops
        ok, failed = 0, []
        for r in records:
            try:
                fileops.whitelist_file(r["path"])
                threatlog.set_status(r["id"], threatlog.WHITELISTED)
                ok += 1
            except (OSError, ValueError) as e:
                failed.append(f"{os.path.basename(r['path'])}: {e}")
        self._done("Белый список", ok, failed)

    def _quarantine(self, records: list[dict]) -> None:
        from analyzer import fileops
        ok, failed = 0, []
        for r in records:
            try:
                qid = fileops.quarantine(r["path"], f"Журнал защиты: {r['text']}")
                threatlog.set_status(r["id"], threatlog.QUARANTINED, qid)
                ok += 1
            except OSError as e:
                failed.append(f"{os.path.basename(r['path'])}: {e}")
        self._done("Карантин", ok, failed)

    def restore_selected(self) -> None:
        records = [r for r in self._selected() if r["status"] == threatlog.QUARANTINED]
        if not records:
            QMessageBox.information(self, "Восстановление", "Выберите файлы в карантине")
            return
        answer = QMessageBox.question(
            self, "Восстановление",
            f"Вернуть файлы на прежнее место ({len(records)})?\n\nИх SHA-256 будет добавлен в "
            "белый список: сканер не будет считать файл угрозой, пока его содержимое не "
            "изменится. Убрать из белого списка — отменой действия во вкладке «Действия».")
        if answer == QMessageBox.StandardButton.Yes:
            self._restore(records)

    def _restore(self, records: list[dict]) -> None:
        from quarantine import restore_file
        from recovery import journal
        import analyzer.fileops  # noqa: F401  (откат «whitelist_remove»)
        ok, failed = 0, []
        for r in records:
            try:
                dest = restore_file(r["qid"])
            except (FileExistsError, ValueError, OSError) as e:
                failed.append(f"{os.path.basename(r.get('path') or '')}: {e}")
                continue
            import hashlib
            sha = r.get("sha256") or hashlib.sha256(dest.read_bytes()).hexdigest()
            journal.log_action(f"Файл «{dest.name}» восстановлен из карантина и добавлен в "
                               "белый список", "whitelist_remove",
                               {"sha256": sha, "path": str(dest)})
            if not r["id"].startswith("q:"):
                threatlog.set_status(r["id"], threatlog.RESTORED)
            ok += 1
        self._done("Восстановление", ok, failed)

    def delete_selected(self) -> None:
        records = [r for r in self._selected() if r["status"] in threatlog.OPEN]
        if records:
            self._delete(records)

    def _delete(self, records: list[dict]) -> None:
        answer = QMessageBox.question(
            self, "Удаление",
            f"Удалить файлы безвозвратно ({len(records)})?\n\nИх SHA-256 будет добавлен в "
            "свою базу сигнатур (signatures/hashes.txt): такой файл будет найден снова.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        from quarantine import delete_file, quarantine_file
        from pathlib import Path
        ok, failed = 0, []
        for r in records:
            try:
                qid = r.get("qid") if r["status"] == threatlog.QUARANTINED else ""
                if not qid:  # файл на месте: через карантин (хэш в базу и запись удаления)
                    if not threatlog.exists(r["path"]):
                        raise OSError("файла уже нет")
                    qid = quarantine_file(Path(r["path"]), f"Удалён из журнала защиты: {r['text']}")
                delete_file(qid)
                if not r["id"].startswith("q:"):
                    threatlog.set_status(r["id"], threatlog.DELETED, qid)
                ok += 1
            except (ValueError, OSError) as e:
                failed.append(f"{os.path.basename(r.get('path') or '')}: {e}")
        self._done("Удаление", ok, failed)

    def dismiss_selected(self) -> None:
        records = self._selected()
        skipped = 0
        for r in records:
            if r["status"] == threatlog.QUARANTINED:
                skipped += 1  # файл в карантине: восстановить или удалить
                continue
            threatlog.dismiss(r["id"])
        self.refresh()
        if skipped:
            QMessageBox.information(self, "Журнал защиты",
                                    f"Файлы в карантине ({skipped}) из списка не убираются: "
                                    "восстановите или удалите их.")
