"""Тестовая версия: панель в углу страниц и окон, страница «Тестирование», комментарии.

Панель в углу: функции этой страницы или окна (выпадающий список), «✓ Исправно» — эталон
(diag.features.mark_ok), «✎ Комментарий» — замечание к функции. Цветная точка — состояние:
зелёная — отмечено исправным, красная — последний запуск с ошибкой, серая — не проверялось.

Комментарии — reports/feedback/comments.jsonl (одна строка на комментарий) и рядом
<время>_<функция>.log (последние строки журнала) и .png (снимок окна). Их читает разработчик.
В релизной версии ничего из этого не создаётся (diag.edition.is_test()).
"""
from collections import Counter
import json
import math
import sys
import time

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QMessageBox,
    QPlainTextEdit, QPushButton, QTableWidgetItem, QVBoxLayout, QWidget,
)

from diag import features
from diag.log import get, tail
import datadirs

log = get("test")
FEEDBACK_DIR = datadirs.REPORTS / "feedback"
COMMENTS_FILE = FEEDBACK_DIR / "comments.jsonl"
KINDS = ["Не работает", "Работает не так, как надо", "Дополнить / пожелание", "Другое"]


class _Bridge(QObject):
    """Запуски завершаются и в фоновых потоках: в интерфейс — сигналом (очередь Qt)."""
    finished = Signal(str)
    delivery_finished = Signal(object)


_bridge: _Bridge | None = None


def bridge() -> _Bridge:
    """Создать в главном потоке (install)."""
    global _bridge
    if _bridge is None:
        _bridge = _Bridge()
        features.listeners.append(_bridge.finished.emit)
    return _bridge


def features_for(area: str) -> list[str]:
    return [f.id for f in features.FEATURES.values() if f.area == area]


def _this_pc() -> str:
    """Описание этого ПК так же, как в отметке «Исправно» (features.mark_ok)."""
    from diag import specs
    return features._pc_short(specs)


def status(fid: str) -> tuple[str, str]:
    """(цвет точки, подсказка)."""
    _, color, tip = _state(features.baseline().get(fid), features.runs().get(fid))
    return color, tip


def _state(ref, last):
    if ref and getattr(sys, "frozen", False) and ref.get("pc") != _this_pc():
        # в собранной программе зелёные — только отмеченные на ЭТОМ компьютере: эталон из
        # сборки (отметки разработчика) по-прежнему сверяется в журнале, но точки им не
        # красятся (комментарий 15.11.2026: «уже проставлены отметки»)
        ref = None
    if last and last.get("ok") is False:
        return "Ошибка", "#e05252", "Последний запуск — с ошибкой: " + "; ".join(last.get("errors") or [])
    if ref:
        return "Исправно", "#3fb950", f"Отмечено исправным {ref.get('verified_at')} (версия {ref.get('version')})"
    if last:
        return "Без отметки", "#d0a020", "Запускалось без ошибок, но ещё не отмечено исправным"
    return "Нет данных", "#8b949e", "Ещё не запускалось в этом сеансе и не отмечено"


def _comment_counts():
    try:
        lines = COMMENTS_FILE.read_text(encoding="utf-8").splitlines()
        return Counter(json.loads(line).get("feature") for line in lines)
    except (OSError, ValueError, TypeError, AttributeError):
        return Counter()


class CommentDialog(QDialog):
    def __init__(self, parent: QWidget | None, fid: str, area_ids: list[str] | None = None,
                 shot_of: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Комментарий к функции")
        self.resize(560, 420)
        self.shot_of = shot_of
        lay = QVBoxLayout(self)
        self.cmb_feature = QComboBox()
        ids = area_ids or list(features.FEATURES)
        for i in ids:
            self.cmb_feature.addItem(features.title(i), i)
        if fid in ids:
            self.cmb_feature.setCurrentIndex(ids.index(fid))
        self.cmb_kind = QComboBox()
        self.cmb_kind.addItems(KINDS)
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText("Что не так или что добавить: что делали, что ожидали, "
                                     "что получилось")
        self.chk_log = QCheckBox("Приложить последние строки журнала")
        self.chk_log.setChecked(True)
        self.chk_shot = QCheckBox("Приложить снимок окна")
        self.chk_shot.setChecked(shot_of is not None)
        self.chk_shot.setEnabled(shot_of is not None)
        for label, w in (("Функция", self.cmb_feature), ("Вид", self.cmb_kind)):
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addWidget(w, 1)
            lay.addLayout(row)
        lay.addWidget(self.text, 1)
        lay.addWidget(self.chk_log)
        lay.addWidget(self.chk_shot)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
    def keyPressEvent(self, event):
        """Esc окно НЕ закрывает (комментарий 15.11.2026): случайное нажатие стирало
        написанный комментарий. Закрыть — «Cancel» или крестиком."""
        if event.key() == Qt.Key.Key_Escape:
            event.accept()
            return
        super().keyPressEvent(event)

    def _save(self):
        text = self.text.toPlainText().strip()
        if not text:
            QMessageBox.information(self, "Комментарий", "Напишите, что не так.")
            return
        fid = self.cmb_feature.currentData()
        save_comment(fid, self.cmb_kind.currentText(), text, self.chk_log.isChecked(),
                     self.shot_of if self.chk_shot.isChecked() else None)
        self.accept()


def save_comment(fid: str, kind: str, text: str, with_log: bool = True,
                 shot_of: QWidget | None = None) -> dict:
    import appinfo
    FEEDBACK_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = FEEDBACK_DIR / f"{stamp}_{fid}"
    item = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "feature": fid,
            "title": features.title(fid), "kind": kind, "text": text,
            "version": appinfo.VERSION, "last_run": features.runs().get(fid),
            "baseline": features.baseline().get(fid)}
    if with_log:
        base.with_suffix(".log").write_text("\n".join(tail(300)), encoding="utf-8")
        item["log"] = base.with_suffix(".log").name
    if shot_of is not None:
        try:
            if shot_of.grab().save(str(base.with_suffix(".png"))):
                item["screenshot"] = base.with_suffix(".png").name
        except Exception:  # noqa: S110 — снимок окна не удался — комментарий сохраняется без него
            pass
    with COMMENTS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")
    log.info("Комментарий к «%s» (%s): %s", item["title"], kind, text)
    return item


class CornerPanel(QFrame):
    """Панель тестирования в правом нижнем углу хоста (страницы или окна)."""

    def __init__(self, host: QWidget, area: str = "", *, floating=True):
        super().__init__(host)
        self.host = host
        self.floating = floating
        self.setObjectName("testCornerPanel")
        self.setStyleSheet(
            "#testCornerPanel { background: palette(window); border: 1px solid palette(mid);"
            " border-radius: 8px; } QPushButton { padding: 3px 8px; }")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 4, 8, 4)
        lay.setSpacing(6)
        self.dot = QLabel("●")
        self.cmb = QComboBox()
        self.cmb.setMinimumWidth(220)
        from ui.icons import icon
        self.btn_ok = QPushButton(icon("check"), "Исправно")
        self.btn_ok.setToolTip("Отметить выбранную функцию исправной на этом компьютере: "
                               "последний успешный запуск станет эталоном")
        self.btn_comment = QPushButton(icon("comment"), "Комментарий")
        for w in (self.dot, self.cmb, self.btn_ok, self.btn_comment):
            lay.addWidget(w)
        self.btn_ok.clicked.connect(self._mark)
        self.btn_comment.clicked.connect(self._comment)
        self.cmb.currentIndexChanged.connect(lambda _: self.refresh())
        if floating:
            host.installEventFilter(self)
        bridge().finished.connect(self.refresh)
        self.set_area(area)

    def set_area(self, area: str) -> None:
        ids = features_for(area)
        self.cmb.blockSignals(True)
        self.cmb.clear()
        for i in ids:
            self.cmb.addItem(features.title(i), i)
        self.cmb.blockSignals(False)
        self.setVisible(bool(ids))
        self.refresh()
        if self.floating:
            self._place()

    def refresh(self, *_) -> None:
        fid = self.cmb.currentData()
        if not fid:
            return
        color, tip = status(fid)
        self.dot.setStyleSheet(f"color: {color}; font-size: 16px;")
        self.dot.setToolTip(tip)
        self.cmb.setToolTip(tip)

    def _place(self) -> None:
        self.adjustSize()
        self.move(self.host.width() - self.width() - 12, self.host.height() - self.height() - 12)
        self.raise_()

    def eventFilter(self, watched, event):
        if watched is self.host and event.type() in (QEvent.Type.Resize, QEvent.Type.Show):
            self._place()
        return False

    def _mark(self) -> None:
        fid = self.cmb.currentData()
        if fid:
            entry = features.mark_ok(fid)
            if not entry["had_run"]:
                QMessageBox.information(self, "Исправно", "Отмечено. В этом сеансе функция "
                                        "ещё не запускалась, поэтому эталон без шагов и времени: "
                                        "сверяться будет только отсутствие ошибок. Чтобы был "
                                        "полный эталон, запустите функцию и отметьте снова.")
            self.refresh()

    def _comment(self) -> None:
        fid = self.cmb.currentData()
        ids = [self.cmb.itemData(i) for i in range(self.cmb.count())]
        CommentDialog(self.window(), fid, ids, shot_of=self.window()).exec()


class TestingPage(QWidget):
    """Страница «Тестирование»: все функции, их состояние, эталоны и комментарии."""

    changed = Signal()

    def __init__(self):
        super().__init__()
        from ui import cards
        from ui.widgets import make_table

        layout = cards.layout(self, "Тестирование", cards.label("Тестовая редакция", "hint"))
        summary = QHBoxLayout()
        frame, box, _ = cards.card("Последние запуски")
        runs = QHBoxLayout()
        self.counters = []
        for title, tone in (("Без ошибок", "good"), ("Ошибки", "bad"), ("Без запуска", "")):
            runs.addWidget(cards.label(title, "body"))
            count = cards.label("", "number")
            cards.tone(count, tone)
            self.counters.append(count)
            runs.addWidget(count)
            runs.addStretch()
        box.addLayout(runs)
        box.addWidget(cards.label("Последние данные для каждой функции.", "hint", True))
        summary.addWidget(frame, 1)
        frame, box, _ = cards.card("Эталоны")
        self.references = cards.label("", "value")
        box.addWidget(self.references)
        box.addWidget(cards.label("Отмечайте исправные функции на этом компьютере. "
                                  "Отклонения от эталона попадут в журнал.", "hint", True))
        summary.addWidget(frame, 1)
        layout.addLayout(summary)
        self.total = cards.label("", "badge")
        frame, box, _ = cards.card("Функции", self.total)
        layout.addWidget(frame, 1)
        row = QHBoxLayout()
        self.search = cards.search("Поиск по функции или разделу")
        self.state_filter = QComboBox()
        self.state_filter.addItems(["Все состояния", "Исправно", "Ошибка", "Без отметки", "Нет данных"])
        row.addWidget(self.search, 1)
        row.addWidget(self.state_filter)
        log = cards.button("Открыть журнал", "list")
        log.clicked.connect(self._open_log)
        row.addWidget(log)
        box.addLayout(row)
        self.table = make_table([("Функция", 275), ("Раздел", 148), ("Состояние", 119),
                                 ("Последний запуск", 175), ("Эталон", 134), ("Комментарии", 118)])
        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setDefaultSectionSize(35)
        self.table.setMinimumHeight(190)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        box.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.selection_buttons = []
        for text, slot in (("Исправно", self._mark), ("Снять отметку", self._unmark),
                           ("Комментарий…", self._comment)):
            primary = slot == self._mark
            button = cards.button(text, "check" if primary else "", primary=primary)
            button.clicked.connect(slot)
            self.selection_buttons.append(button)
            row.addWidget(button)
        row.addStretch()
        feedback = cards.button("Папка комментариев", "folder")
        feedback.clicked.connect(self._open_feedback)
        row.addWidget(feedback)
        box.addLayout(row)
        self._delivery_controls(row, box)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.search.textChanged.connect(self._filter)
        self.state_filter.currentIndexChanged.connect(self._filter)
        bridge().finished.connect(self.refresh)
        self.refresh()

    def _delivery_controls(self, row, box):
        from diag import delivery, edition, support
        from ui import cards

        if not edition.is_test():
            return
        self.send_status = cards.label("", "hint", True)
        self.send_status.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.send_status.hide()
        box.addWidget(self.send_status)
        self.send_button = cards.button("Отправить сводки сейчас", "up", primary=True)
        row.addWidget(self.send_button)
        self.send_button.ensurePolished()
        self.send_button.setMinimumWidth(self.send_button.sizeHint().width())
        if support.SENDING_AVAILABLE:
            self.send_button.setStyleSheet(
                "QPushButton:disabled { background:rgba(35,128,240,0.24); color:palette(text); }")
            self.send_button.setToolTip(
                "Отправить новые события разрешённых категорий без ожидания суток. Повтор через 15 минут. "
                "Отчёты о сбоях и полные журналы не отправляются этой кнопкой.")
            self._sending = False
            self._send_timer = QTimer(self)
            self._send_timer.setInterval(1000)
            self._send_timer.setTimerType(Qt.TimerType.PreciseTimer)
            self._send_timer.timeout.connect(self._update_send_button)
            self._start_cooldown(delivery.manual_remaining())
            self.send_button.clicked.connect(self._send_now)
            bridge().delivery_finished.connect(self._sent)
        else:
            self.send_button.setEnabled(False)
            self.send_button.setToolTip("Для этой сборки не настроена отправка на сервер.")

    def _start_cooldown(self, seconds):
        self._send_started = time.monotonic()
        self._send_interval = seconds
        if seconds > 0:
            self._send_timer.start()
        self._update_send_button()

    def _update_send_button(self):
        elapsed = time.monotonic() - self._send_started
        remaining = math.ceil(self._send_interval - elapsed)
        if remaining > 0:
            minutes, seconds = divmod(remaining, 60)
            self.send_button.setText(f"Повтор через {minutes:02d}:{seconds:02d}")
        else:
            self._send_timer.stop()
            self.send_button.setText("Отправляем…" if self._sending else "Отправить сводки сейчас")
        self.send_button.setEnabled(remaining <= 0 and not self._sending)

    def _send_now(self):
        from diag import delivery
        from ui import cards

        self.send_button.setEnabled(False)
        self._sending = True
        self.send_status.setText("Проверяем очередь…")
        self.send_status.show()
        cards.tone(self.send_status, "info")
        if not delivery.request_now(bridge().delivery_finished.emit):
            self._sending = False
            self.send_status.setText("Отправка сейчас недоступна")
            cards.tone(self.send_status, "warn")
        self._start_cooldown(delivery.manual_remaining())

    @Slot(object)
    def _sent(self, results):
        from ui import cards

        self._sending = False
        self._update_send_button()
        messages = {
            "disabled": "Отправка отключена",
            "integrity": "Не удалось проверить сборку",
            "denied": "Сервер отказал в доступе",
            "rejected": "Сервер отклонил сводку",
            "error": "Ошибка отправки",
            "waiting": "Повторим позже",
        }
        parts = []
        if results.get("sent"):
            parts.append(f"Отправлено сводок — {results['sent']}")
        if results.get("duplicate"):
            parts.append("Уже получено сервером")
        issues = [message for key, message in messages.items() if results.get(key)]
        self.send_status.setText(" · ".join(parts + issues) or "Нет новых событий")
        cards.tone(self.send_status, "warn" if issues else "good" if parts else "")

    def _selected(self) -> str | None:
        selected = self.table.selectionModel().selectedRows()
        if selected and not self.table.isRowHidden(selected[0].row()):
            return selected[0].data(Qt.ItemDataRole.UserRole)
        return None

    def _selection_changed(self):
        selected = self._selected() is not None
        for button in self.selection_buttons:
            button.setEnabled(selected)

    def _filter(self):
        query = self.search.text().casefold().strip()
        state = self.state_filter.currentText() if self.state_filter.currentIndex() else ""
        count = 0
        for row in range(self.table.rowCount()):
            match = not state or self.table.item(row, 2).text() == state
            if match and query:
                match = any(query in self.table.item(row, col).text().casefold() for col in (0, 1))
            self.table.setRowHidden(row, not match)
            count += match
        if not self._selected():
            self.table.clearSelection()
        self._selection_changed()
        self.total.setText(f"Найдено: {count}" if query or state else f"Всего: {count}")

    def refresh(self, *_) -> None:
        runs, ref = features.runs(), features.baseline()
        comments = _comment_counts()
        keep = self._selected()
        self.table.setRowCount(0)
        counts = [0, 0, 0]
        marked = 0
        for f in features.FEATURES.values():
            r = self.table.rowCount()
            self.table.insertRow(r)
            name = QTableWidgetItem(f.title)
            name.setData(Qt.ItemDataRole.UserRole, f.id)
            last, base = runs.get(f.id), ref.get(f.id)
            marked += bool(base)
            if not last:
                counts[2] += 1
            elif last.get("ok") is False:
                counts[1] += 1
            else:
                counts[0] += 1
            label, color, tip = _state(base, last)
            state = QTableWidgetItem(label)
            state.setForeground(QColor(color))
            state.setToolTip(tip)
            last_text = "—"
            if last:
                when = time.strftime("%d.%m %H:%M", time.localtime(last.get("time", 0)))
                duration = last.get("duration")
                last_text = f"{when}  ·  {duration:.2f} с" if isinstance(duration, (int, float)) else when
            last_item = QTableWidgetItem(last_text)
            if last:
                result = "Ошибка" if last.get("ok") is False else "Без ошибок"
                last_item.setToolTip(last_text + " — " + ("; ".join(last.get("errors") or []) or result))
            reference = QTableWidgetItem(str(base.get("verified_at", "—")) if base else "—")
            if base:
                reference.setToolTip(f"Версия {base.get('version')} — {base.get('pc', '')}")
            where = f.area if not f.area[0].isascii() else f"окно {f.area}"
            values = [name, QTableWidgetItem(where), state, last_item, reference, QTableWidgetItem(str(comments[f.id]))]
            for col, item in enumerate(values):
                self.table.setItem(r, col, item)
            if f.id == keep:
                self.table.selectRow(r)
        for label, count in zip(self.counters, counts):
            label.setText(str(count))
        self.references.setText(f"Отмечено {marked} из {self.table.rowCount()} функций")
        self._filter()

    def _mark(self):
        fid = self._selected()
        if fid:
            features.mark_ok(fid)
            self.refresh()

    def _unmark(self):
        fid = self._selected()
        if fid:
            features.unmark(fid)
            self.refresh()

    def _comment(self):
        fid = self._selected()
        if fid and CommentDialog(self.window(), fid).exec():
            self.refresh()

    def _open_feedback(self):
        FEEDBACK_DIR.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(FEEDBACK_DIR.resolve())))

    def _open_log(self):
        from diag.log import LOG_FILE
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(LOG_FILE.resolve())))


class WindowAttacher(QObject):
    """Тестовая версия: панель в угол каждого окна инструмента при первом показе."""

    def __init__(self, app):
        super().__init__(app)
        self._done: set[int] = set()
        from ui import apphooks  # общий фильтр приложения (ui/apphooks.py)
        apphooks.on_show(self._on_show)

    def _on_show(self, watched) -> None:
        name = type(watched).__name__
        if features_for(name) and id(watched) not in self._done:
            self._done.add(id(watched))
            CornerPanel(watched, name)
