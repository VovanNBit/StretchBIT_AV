"""Окно «Уязвимые драйверы»: драйверы системы по базе LOLDrivers (scanner/drivers.py)."""
import threading

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QHBoxLayout, QLabel, QMenu, QMessageBox, QPushButton, QVBoxLayout,
)

from diag import edition
from recovery import activity
from scanner import drivers
from scanner.driver_advisories import ReviewBatch
from ui.access import ToolAdminButton
from ui.widgets import SortItem, TaskProgress, make_tree

COLORS = {"danger": "#c0392b", "warning": "#d68910"}
PATH_ROLE = Qt.ItemDataRole.UserRole


class _Bridge(QObject):
    broker_available = Signal(bool)
    done = Signal(object, object)   # список Driver, ошибка
    progress = Signal(int, int)


class DriversWindow(QDialog):
    journal_changed = Signal()
    exclusions_changed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Уязвимые драйверы")
        self.setWindowFlag(Qt.WindowType.Window)
        self.resize(1180, 680)
        self.items: list[drivers.Driver] = []
        self._busy = False
        self.bridge = _Bridge()
        self.bridge.done.connect(self._on_done)
        self.bridge.progress.connect(self._on_progress)

        layout = QVBoxLayout(self)
        hint = QLabel(
            "Вредонос с правами администратора может поставить старый подписанный драйвер с "
            "известной уязвимостью и через него выключить антивирус (атака BYOVD). Подпись у "
            "такого драйвера настоящая, поэтому драйверы сверяются с базой LOLDrivers: по хэшу "
            "файла и Authenticode-хэшу. При совпадении имени программа сопоставляет версии и "
            "при необходимости запрашивает публичные записи по номерам CVE.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.windows_state = QLabel()
        self.windows_state.setWordWrap(True)
        layout.addWidget(self.windows_state)

        row = QHBoxLayout()
        self.btn_scan = QPushButton("Проверить драйверы")
        self.btn_scan.setMinimumHeight(32)
        self.btn_scan.clicked.connect(self.scan)
        self.chk_all = QCheckBox("Показывать все драйверы (и исключения)")
        self.chk_all.toggled.connect(self._fill)
        self.status = QLabel("")
        row.addWidget(self.btn_scan)
        row.addWidget(self.chk_all)
        row.addWidget(self.status, 1)
        self.admin_button = ToolAdminButton("drivers", "btnDrivers")
        self.admin_button.setMinimumHeight(self.btn_scan.minimumHeight())
        row.addWidget(self.admin_button)
        self.bridge.broker_available.connect(self.admin_button.refresh)
        layout.addLayout(row)
        self.progress = TaskProgress("Проверка драйверов")
        layout.addWidget(self.progress)

        self.tree = make_tree(["Драйвер", "Версия", "Служба", "Состояние", "Запуск", "Вердикт"],
                              [165, 115, 135, 115, 120, 470], multi=False)
        self.tree.setSortingEnabled(True)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(lambda item, col: self.describe())
        layout.addWidget(QLabel("Двойной щелчок или правая кнопка → «Описание»: хэш, версия, "
                                "описание из базы, к чему относится драйвер и что с ним делать."))
        layout.addWidget(self.tree, 1)
        self._show_windows_state()

    def _show_windows_state(self) -> None:
        state = drivers.blocklist_status()
        text = {True: "включён", False: "ВЫКЛЮЧЕН", None: "неизвестно"}
        self.windows_state.setText(
            f"Защита Windows: список блокировки уязвимых драйверов Microsoft — "
            f"{text[state['blocklist']]}, целостность памяти (HVCI) — {text[state['hvci']]}. "
            "Они не дают загрузить часть известных драйверов, но список Microsoft обновляется "
            "редко и не полон.")

    def showEvent(self, event):
        super().showEvent(event)
        if self._busy:
            return
        if self.items:
            self.admin_button.refresh()
        else:
            self.scan()

    def scan(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.btn_scan.setEnabled(False)
        self.progress.start()
        self.status.setText("Читаю список драйверов...")

        def job():
            try:
                from service import toolclient, toolviews
                broker = toolclient.available("drivers.list")
                self.bridge.broker_available.emit(broker)
                db = drivers.load_db()
                if not broker and not len(db):
                    self.bridge.done.emit([], "Обновите базы для проверки драйверов по LOLDrivers.")
                    return
                found = toolviews.driver_list() if broker else drivers.list_drivers()
                excluded = drivers.excluded_hashes()
                reviews = ReviewBatch()
                for i, d in enumerate(found, 1):
                    if not broker or not d.sha256:
                        drivers.check(d, db, excluded)
                    else:
                        d.excluded = d.sha256 in excluded
                    reviews.review(d)
                    if i == 1 or i % 10 == 0 or i == len(found):
                        self.bridge.progress.emit(i, len(found))
                self.bridge.done.emit(found, None)
            except Exception as e:
                self.bridge.done.emit([], f"{type(e).__name__}: {e}")

        threading.Thread(target=job, daemon=True).start()

    def _on_progress(self, done: int, total: int) -> None:
        self.progress.advance(done, total)
        self.status.setText(f"Проверяю: {done} из {total}")

    def _on_done(self, found, error) -> None:
        self._busy = False
        self.progress.finish()
        self.btn_scan.setEnabled(True)
        if error:
            self.status.setText(error)
            return
        self.items = found
        bad = [d for d in found if d.level == "danger"]
        weak = [d for d in found if d.level == "warning"]
        self.status.setText(f"Драйверов: {len(found)}. Уязвимых и вредоносных: {len(bad)}, "
                            f"предупреждений: {len(weak)}.")
        activity.record("drivers", f"Проверка драйверов: {len(found)}, найдено {len(bad)}",
                        found=[f"{d.path}: {d.verdict()}" for d in bad + weak])
        self._fill()

    def _fill(self) -> None:
        self.tree.setSortingEnabled(False)
        self.tree.clear()
        for d in self.items:
            if d.level == "clean" and not self.chk_all.isChecked():
                continue  # в том числе исключения: видны с «Показывать все»
            state = "загружен" if d.running or d.loaded else (
                "не загружен" if d.service else "без службы")
            start = drivers.START_TEXT.get(d.start, "") if d.start is not None else ""
            item = SortItem([d.name, d.version or "—", d.service, state, start, d.verdict()])
            item.setData(0, PATH_ROLE, d.path)
            item.setData(1, SortItem.SORT_ROLE, drivers.version_parts(d.version) or ())
            item.setData(5, SortItem.SORT_ROLE, {"danger": 0, "warning": 1, "clean": 2}[d.level])
            info = [d.verdict()]
            if d.entry and d.entry.version:
                info.append(f"Образец LOLDrivers — {d.entry.version}")
            if d.review:
                info.append(d.review)
            item.setToolTip(5, "\n".join(info))
            color = COLORS.get(d.level)
            if color:
                for col in range(self.tree.columnCount()):
                    item.setForeground(col, QBrush(QColor(color)))
            self.tree.addTopLevelItem(item)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(5, Qt.SortOrder.AscendingOrder)

    def _selected(self) -> drivers.Driver | None:
        item = self.tree.currentItem()
        if item is None:
            return None
        path = item.data(0, PATH_ROLE)
        return next((d for d in self.items if d.path == path), None)

    def _menu(self, pos) -> None:
        d = self._selected()
        if d is None:
            return
        menu = QMenu(self)
        from analyzer import fileops
        menu.addAction("Описание", self.describe)
        menu.addSeparator()
        menu.addAction("Открыть в анализаторе", lambda: self._analyze(d))
        menu.addAction("Найти сведения о версии", lambda: self._search(d))
        menu.addAction("Проверить на VirusTotal (по хэшу)",
                       lambda: self._online(d)).setEnabled(bool(d.sha256))
        menu.addAction("Показать в проводнике", lambda: fileops.show_in_explorer(d.path))
        if d.service:
            act = menu.addAction("Отключить службу драйвера", lambda: self._disable(d))
            act.setEnabled(d.start != 4)
        if d.sha256 and d.entry is not None:
            if d.excluded:
                menu.addAction("Убрать из исключений", lambda: self._exclude(d, False))
            else:
                menu.addAction("Добавить в исключения (доверяю)",
                               lambda: self._exclude(d, True))
        menu.addAction("Копировать SHA-256", lambda: self._copy(d.sha256))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def describe(self) -> None:
        """Всё о драйвере: хэши, версия, производитель, описание из базы, устройства и
        программы, к которым он относится, и действия."""
        d = self._selected()
        if d is None:
            return
        from ui.details import show_details
        state = "загружен" if d.running or d.loaded else (
            "не загружен" if d.service else "без службы")
        rows = [("Драйвер", d.name), ("Путь", d.path), ("Вердикт", d.verdict()),
                ("Версия файла", d.version or "Нет данных"),
                ("Образец LOLDrivers", (d.entry.version or "Версия неизвестна") if d.entry else ""),
                ("Установка устройства", ".".join(reversed(d.installed_on.split("-"))) if d.installed_on else ""),
                ("Проверка CVE", d.review),
                ("Версия продукта", d.info.get("ProductVersion", "")),
                ("Производитель", d.info.get("CompanyName", "")),
                ("Продукт", d.info.get("ProductName", "")),
                ("Описание файла", d.info.get("FileDescription", "")),
                ("SHA-256", d.sha256),
                ("Служба", f"{d.service} ({d.display})" if d.display else d.service),
                ("Состояние", state),
                ("Запуск", drivers.START_TEXT.get(d.start, "") if d.start is not None else ""),
                ("Ошибка чтения", d.error)]
        if d.entry is not None:
            rows += [("В базе LOLDrivers", f"{d.entry.category}: {d.entry.name}"),
                     ("Номера CVE", ", ".join(d.entry.cves) if not d.review else ""),
                     ("Описание из базы", d.entry.description)]
        rows += [("Устройство", "; ".join(drivers.devices(d.service)) if d.service else ""),
                 ("Относится к программе", "; ".join(drivers.related_programs(d))
                  or "не найдено (драйвер Windows или устройства)")]
        actions = [("Открыть в анализаторе", lambda dialog: self._analyze(d)),
                   ("Найти сведения о версии", lambda dialog: self._search(d))]
        if d.sha256:
            actions.append(("VirusTotal (по хэшу)", lambda dialog: self._online(d)))
        if d.service and d.start != 4:
            actions.append(("Отключить службу", lambda dialog: self._disable(d)))
        show_details(self, f"Драйвер {d.name}", rows, actions, width=820)

    def _analyze(self, d: drivers.Driver) -> None:
        from ui.details import main_window
        main = main_window()
        if main is not None:
            main.open_analyzer(d.path)

    @staticmethod
    def _online(d: drivers.Driver) -> None:
        """Страница файла на VirusTotal по SHA-256 (уходит только хэш, не сам файл)."""
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        QDesktopServices.openUrl(QUrl(f"https://www.virustotal.com/gui/file/{d.sha256}"))

    @staticmethod
    def _search(d: drivers.Driver) -> None:
        """Поиск бюллетеня в браузере по явному действию пользователя."""
        from urllib.parse import quote_plus
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        words = [d.name, d.info.get("CompanyName", ""), d.version, "driver security update"]
        if d.entry:
            words.extend(d.entry.cves[:3])
        query = " ".join(w for w in words if w)
        QDesktopServices.openUrl(QUrl(f"https://www.google.com/search?q={quote_plus(query)}"))

    def _exclude(self, d: drivers.Driver, on: bool) -> None:
        if on:
            scope = ("Исключение попадёт в будущие сборки обеих редакций." if edition.edits_project()
                     else "Исключение сохранится только в этом профиле.")
            answer = QMessageBox.question(
                self, "Исключения",
                f"{d.name}: {d.verdict()}.\n\nДоверять этому драйверу (по хэшу файла)? Он "
                f"перестанет показываться как уязвимый. {scope} "
                "Убрать: правый клик здесь или «Журнал» → «Исключения».")
            if answer != QMessageBox.StandardButton.Yes:
                return
            drivers.exclude(d)
        else:
            drivers.include(d)
            if d.excluded:
                QMessageBox.information(self, "Исключения", "Драйвер остаётся в другом списке исключений.")
                return
        activity.record("drivers", f"{d.name}: {'в исключениях' if on else 'убран из исключений'}")
        self.exclusions_changed.emit()
        self._fill()

    @staticmethod
    def _copy(text: str) -> None:
        from PySide6.QtWidgets import QApplication
        QApplication.clipboard().setText(text)

    def _disable(self, d: drivers.Driver) -> None:
        answer = QMessageBox.question(
            self, "Отключить драйвер",
            f"Служба {d.service} ({d.name}) больше не будет запускаться. Если это драйвер "
            "нужного устройства или программы (например, утилиты производителя ноутбука), "
            "они перестанут работать; отменить можно в журнале действий.\n\nОтключить?")
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            from service import toolclient, toolviews
            if getattr(d, "broker_ref", "") and toolclient.available("drivers.disable"):
                message = toolclient.run("drivers.disable", ref=toolviews.reference(d))
            else:
                message = drivers.disable_service(d.service)
        except PermissionError as e:
            message = str(e) or "Для этой операции требуется отдельное подтверждение администратора."
        except OSError as e:
            message = f"Не удалось: {e}"
        else:
            d.start = 4
            activity.record("drivers", message)
            self.journal_changed.emit()
            self._fill()
        QMessageBox.information(self, "Драйвер", message)
