from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QHBoxLayout, QHeaderView, QLabel, QMenu, QMessageBox, QPushButton,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

import autoruns.actions  # noqa: F401  (регистрирует откат действий автозапуска)
import scanner.overrides  # noqa: F401  (откат исключений хэшей и правил)
import networkmonitor.firewall  # noqa: F401  (регистрирует откат блокировок)
import recovery.actions  # noqa: F401  (регистрирует откат исправлений системы)
import usbguard.repair  # noqa: F401  (откат восстановления флешки)
import toolbox.decoys  # noqa: F401  (откат создания и удаления ловушек)
import toolbox.stealerguard  # noqa: F401  (откат разрешений защиты от стилеров)
import vpn.dnsguard  # noqa: F401  (откат DNS на время VPN)
import vpn.killswitch  # noqa: F401  (откат kill switch)
import vpn.xray  # noqa: F401  (откат системного прокси)
from ui.widgets import TaskProgress
from recovery import journal

ID_ROLE = Qt.ItemDataRole.UserRole + 1


# где сделано действие: «Перейти к месту действия» (обработку делает главное окно)
PLACES = {
    "firewall_remove": "net_block", "firewall_restore": "net_block",
    "quarantine_restore": "protect_journal", "whitelist_remove": "protect_journal",
    "reg_set": "autoruns", "move_back": "autoruns", "service_start": "autoruns",
    "task_enable": "autoruns",
    "reg_restore": "system_checks", "reg_restore_many": "system_checks",
    "hosts_restore": "system_checks", "service_mode": "system_checks",
    "task_enabled": "system_checks", "firewall_state": "system_checks",
    "bcd_set": "system_checks", "assoc_restore": "assoc",
    "fp_hash_restore": "false_positives", "fp_rule_enable": "false_positives",
    "vpn_killswitch_off": "vpn_settings", "vpn_dns_restore": "vpn_settings",
    "vpn_proxy_restore": "vpn_connect", "vpn_disconnect": "vpn_connect",
    "driver_enable": "drivers", "ext_restore": "extensions", "notify_allow": "extensions",
    "usb_attrs": "usb", "usb_moves": "usb", "usb_unvaccinate": "usb",
    "decoys_remove": "protection", "decoys_create": "protection",
    "stealer_untrust": "protection", "file_rename": "file",
}
TEST_ONLY_PLACES = {"false_positives"}   # окна есть только в тестовой версии (diag/edition)


def place_of(op: str) -> str | None:
    """Куда ведёт «Перейти к месту действия»; None — некуда (в том числе окно, которого нет
    в релизной версии: «Ложные срабатывания»)."""
    place = PLACES.get(op)
    if place in TEST_ONLY_PLACES:
        from diag import edition
        if not edition.is_test():
            return None
    return place


class JournalPage(QWidget):
    undone = Signal(object)  # запись журнала, действие которой отменено
    goto = Signal(str, object)  # место из PLACES, запись журнала
    broker_undone = Signal(object, object)

    def __init__(self, show_title: bool = True):
        super().__init__()
        self._broker_busy = False
        self.broker_undone.connect(self._broker_undo_done)
        layout = QVBoxLayout(self)
        margin = (16, 12, 16, 12) if show_title else (4, 4, 4, 4)
        layout.setContentsMargins(*margin)
        if show_title:  # на общей странице «Журнал действий» заголовок свой
            title = QLabel("Журнал действий")
            title.setStyleSheet("font-size: 20pt; font-weight: 600;")
            layout.addWidget(title)
        hint = QLabel(
            "Исправления, которые сделала программа: автозапуск, проверка системы, карантин, "
            "сеть, VPN. Выберите действия (несколько: с Ctrl или Shift) и нажмите «Отменить "
            "действие»; правый клик — отменить или перейти к месту действия. Действия, которые "
            "уже сняты другим путём, и повторы одного и того же из журнала убираются сами. "
            "Записи «Сбой» (оранжевые) — системная программа не выполнила работу: двойной "
            "щелчок покажет, что случилось и что сделать.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.progress = TaskProgress("Отмена выбранных действий")
        layout.addWidget(self.progress)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Время", "Действие", "Статус"])
        self.tree.setRootIsDecorated(False)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)  # Ctrl, Shift
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(lambda item, col: self._goto(item))
        header = self.tree.header()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(False)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tree.setColumnWidth(0, 160)
        self.tree.setColumnWidth(2, 160)
        self.tree.setAlternatingRowColors(True)
        layout.addWidget(self.tree, 1)

        row = QHBoxLayout()
        undo = QPushButton("Отменить действие")
        undo.clicked.connect(self.undo_selected)
        row.addWidget(undo)
        if show_title:
            refresh = QPushButton("Обновить")
            refresh.clicked.connect(self.refresh)
            row.addWidget(refresh)
        row.addStretch()
        layout.addLayout(row)
        self.refresh()

    def _record(self, item) -> dict | None:
        record_id = item.data(0, ID_ROLE) if item is not None else None
        return next((r for r in journal.read_all() if r["id"] == record_id), None)

    def _menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        record = self._record(item)
        if record is None:
            return
        menu = QMenu(self)
        if record.get("notice"):
            menu.addAction("Подробнее", lambda: self._details(record))
            menu.exec(self.tree.viewport().mapToGlobal(pos))
            return
        undo = menu.addAction("Отменить действие", self.undo_selected)
        undo.setEnabled(not record["undone"])
        place = menu.addAction("Перейти к месту действия", lambda: self._goto(item))
        place.setEnabled(place_of(record["op"]) is not None)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _details(self, record: dict) -> None:
        from toolbox.windows import info_dialog
        info_dialog(self, record["title"], record["data"].get("details", ""), width=760)

    def _goto(self, item) -> None:
        record = self._record(item)
        if record is not None and record.get("notice"):
            self._details(record)
            return
        place = place_of(record["op"]) if record is not None else None
        if place is not None:
            self.goto.emit(place, record)

    def refresh(self) -> None:
        journal.cleanup()  # снятые другим путём и повторы — убрать
        self.tree.clear()
        for record in reversed(journal.read_all()):
            status = f"Отменено {record['undone_at']}" if record["undone"] else "Выполнено"
            if record.get("notice"):
                status = "Сбой (подробнее — двойной щелчок)"
            item = QTreeWidgetItem([record["time"].replace("T", " "), record["title"], status])
            item.setData(0, ID_ROLE, record["id"])
            if record.get("notice"):
                for col in range(3):
                    item.setForeground(col, QBrush(QColor("darkorange")))
            elif record["undone"]:
                for col in range(3):
                    item.setForeground(col, QBrush(QColor("gray")))
            self.tree.addTopLevelItem(item)

    def _undo_elevated(self, ids: list[str]) -> None:
        """Не повышать локальный журнал и не загружать профиль другого администратора."""
        from service import toolclient
        if self._broker_busy or not toolclient.available("journal.legacy_undo"):
            QMessageBox.warning(self, "Отмена действия",
                                "Откат с правами требует доступного проверяемого backend; "
                                "запуск старого --undo отключён.")
            return
        self._undo_broker([], {r["id"]: r for r in journal.read_all()}, legacy_ids=ids)

    def undo_selected(self) -> None:
        if self._broker_busy:
            return
        records = {r["id"]: r for r in journal.read_all()}
        # порядок списка: сверху новые, поэтому действия отменяются от последнего к первому
        items = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        items = [it for it in items if it.isSelected()
                 and not records.get(it.data(0, ID_ROLE), {}).get("undone", True)
                 and not records.get(it.data(0, ID_ROLE), {}).get("notice")]
        if not items:
            QMessageBox.information(self, "Журнал",
                                    "Выберите в списке действия, которые ещё не отменены")
            return
        lines = "\n".join(f"• {it.text(1)}" for it in items[:10])
        if len(items) > 10:
            lines += f"\n...и ещё {len(items) - 10}"
        answer = QMessageBox.question(
            self, "Отмена действия",
            f"Отменить действия ({len(items)})?\n\n{lines}" if len(items) > 1
            else f"Отменить действие?\n\n{items[0].text(1)}")
        if answer != QMessageBox.StandardButton.Yes:
            return
        from service import toolclient
        broker_ids = [it.data(0, ID_ROLE) for it in items
                      if records[it.data(0, ID_ROLE)].get("where") == "service" and
                      records[it.data(0, ID_ROLE)].get("op", "").startswith("tool.")]
        from service.toollegacy import SUPPORTED
        legacy_ids = []
        if toolclient.available("journal.legacy_undo"):
            for it in items:
                key = it.data(0, ID_ROLE)
                row = records[key]
                personal = row.get("data", {}).get("hive") == "HKCU" or row.get("op") == "reg_restore_many" and \
                    all(node.get("hive") == "HKCU" for node in row.get("data", {}).get("items", []))
                if key not in broker_ids and (row.get("where") == "service" or
                        row.get("mac") and row.get("op") in SUPPORTED and
                        not personal):
                    legacy_ids.append(key)
        if (broker_ids or legacy_ids) and toolclient.available("journal.undo_batch"):
            self._undo_broker(broker_ids, records, legacy_ids=legacy_ids)
            items = [it for it in items if it.data(0, ID_ROLE) not in broker_ids + legacy_ids]
            if not items:
                return
        messages, errors, denied = [], [], []
        verified = {}
        local_ids = [it.data(0, ID_ROLE) for it in items
                     if records[it.data(0, ID_ROLE)].get("mac") and
                     records[it.data(0, ID_ROLE)].get("where") != "service"]
        if local_ids and toolclient.available("journal.verify_local"):
            from service import toolviews
            try:
                verified = toolviews.verify_local_journal(local_ids)
            except (OSError, ValueError) as error:
                QMessageBox.warning(self, "Проверка подписи журнала", str(error))
                return
        from service import elevate
        for it in items:
            record_id = it.data(0, ID_ROLE)
            try:
                try:
                    messages.append(journal.undo(record_id, verified_digest=verified.get(record_id)))
                except journal.UnsignedRecord as unsigned:
                    if QMessageBox.question(
                            self, "Запись без подписи",
                            "Эта запись журнала не подписана: она сделана прежней версией или "
                            "без прав администратора — или её дописала другая программа. "
                            "Отменяйте, только если узнаёте это действие.\n\n"
                            f"{unsigned}\n\nОтменить?") != QMessageBox.StandardButton.Yes:
                        continue
                    messages.append(journal.undo(record_id, unsigned_ok=True))
            except (ValueError, OSError) as exc:
                if elevate.wanted("recovery") and elevate.needs_admin(exc):
                    denied.append(record_id)  # окно без прав: отменить процессом с правами
                    continue
                errors.append(f"{it.text(1)}: {exc}")
                continue
            self.undone.emit(records[record_id])
        if denied:
            self._undo_elevated(denied)
        self.refresh()
        if errors:
            QMessageBox.warning(
                self, "Отмена действия", f"Отменено: {len(messages)}. Не удалось: {len(errors)}"
                "\n\n" + "\n".join(errors[:10]))
        elif len(messages) == 1:
            QMessageBox.information(self, "Отмена действия", messages[0])
        else:
            QMessageBox.information(self, "Отмена действия", f"Отменено действий: {len(messages)}")

    def _undo_broker(self, ids, records, *, legacy_ids=()):
        import threading
        from service import toolclient
        self.progress.start()
        self._broker_busy = True
        def work():
            result = {"undone": [], "messages": [], "errors": []}
            try:
                if ids:
                    plan = toolclient.run("journal.plan", ids=ids, wait_busy=5)
                    result = toolclient.run("journal.undo_batch", ref=plan["ref"], wait_busy=5)
                if legacy_ids:
                    from service import toolviews
                    legacy = toolviews.legacy_undo(list(legacy_ids), records,
                        local=any(records[key].get("where") != "service" for key in legacy_ids))
                    for field in ("undone", "messages", "errors"):
                        result[field].extend(legacy[field])
            except Exception as error:
                result["errors"].append(str(error))
            self.broker_undone.emit(result, records)
        threading.Thread(target=work, daemon=True).start()

    def _broker_undo_done(self, result, records):
        self.progress.finish()
        self._broker_busy = False
        for key in result["undone"]:
            self.undone.emit(records[key])
            if records[key].get("op") == "pslog_policy_restore":
                from ui import settings as cfg
                cfg.set_("protect/pslog_all", False)  # Только исходный GUI, не профиль UAC-администратора.
        self.refresh()
        text = f"Отменено действий: {len(result['undone'])}"
        if result["errors"]:
            QMessageBox.warning(self, "Отмена действия", text + "\n\n" + "\n".join(result["errors"][:10]))
        else:
            QMessageBox.information(self, "Отмена действия", text)
