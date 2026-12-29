"""Подробности обновления и подключение ядра. Сеть и Планировщик вне GUI-потока."""
import threading
import time

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QHeaderView, QLabel, QMessageBox,
                               QPushButton, QProgressBar, QTableWidget, QTableWidgetItem,
                               QTextEdit, QVBoxLayout, QWidget)

import feedstate as fs
from diag import core_status, events


def stamp(value):
    return time.strftime("%d.%m %H:%M", time.localtime(value)) if value else "—"


def remaining(data):
    seconds = max(0, int(data.get("next", 0) - time.time()))
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"


def reason(row):
    text = fs.REASONS.get(row.get("reason"), "")
    if row.get("http"):
        text += " " + str(row["http"])
    return text or ("Ошибка" if row.get("result") == "failed" else "—")


class DiagnosticStatus(QWidget):
    probe_step = Signal(str, bool)

    def __init__(self, window):
        super().__init__()
        self.window = window
        self.data = {}
        self.mode = events.installation()
        self.probing = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.toggle = QPushButton("Показать состояние источников и ядра")
        self.toggle.setCheckable(True)
        layout.addWidget(self.toggle)
        self.box = QFrame()
        layout.addWidget(self.box)
        body = QVBoxLayout(self.box)
        body.setContentsMargins(0, 4, 0, 0)
        self.core = QLabel()
        self.core.setWordWrap(True)
        self.core.setTextFormat(Qt.TextFormat.PlainText)
        body.addWidget(self.core)
        self.reconnect = QPushButton("Повторить подключение")
        self.reconnect.clicked.connect(self.retry)
        body.addWidget(self.reconnect)
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        body.addWidget(self.summary)
        self.table = QTableWidget(len(fs.SOURCES), 5)
        self.table.setHorizontalHeaderLabels(["Источник", "Состояние", "Загружено", "Успешно", "Причина"])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setMinimumHeight(248)
        self.table.cellDoubleClicked.connect(self.details)
        body.addWidget(self.table)
        actions = QHBoxLayout()
        body.addLayout(actions)
        self.test = QPushButton("Проверить доступность")
        self.resume = QPushButton("Докачать недостающие")
        self.update_all = QPushButton("Обновить все базы")
        for button in (self.test, self.resume, self.update_all):
            actions.addWidget(button)
        self.test.clicked.connect(self.probe)
        self.resume.clicked.connect(lambda: self.window.update_databases_manual(True))
        self.update_all.clicked.connect(lambda: self.window.update_databases_manual(False))
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        body.addWidget(self.progress)
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(135)
        self.log.hide()
        body.addWidget(self.log)
        self.probe_step.connect(self.progress_step)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.tick)
        self.toggle.toggled.connect(self.expand)
        self.box.hide()
        self.display({}, False, False)

    def expand(self, show):
        self.box.setVisible(show)
        self.toggle.setText(("Скрыть" if show else "Показать") + " состояние источников и ядра")
        if show:
            core_status.inspect_async(True)
            self.tick()
            self.timer.start()
        else:
            self.timer.stop()

    def tick(self):
        state = core_status.snapshot()
        online = bool(getattr(self.window, "service", None)) and not getattr(self.window, "_backend_offline", False)
        label = "подключено" if online else "нет связи"
        mode = {"zip": "Задание ZIP", "installer": "Служба Windows", "source": "Исходники"}[self.mode]
        code = state.get("code")
        suffix = f" (0x{code & 0xFFFFFFFF:X})" if code is not None else ""
        failure = fs.REASONS.get(state["reason"], "")
        self.core.setText(f"Фоновое ядро · {label}    {mode} · {state.get('state', '—')}{suffix}\n"
                          f"Процесс · {state.get('process', '—')}    Версия · {state['version'] or '—'}    "
                          f"Подключение · {stamp(state['last'])}    Попыток · {state['attempts']}"
                          + ("\n" + (state["busy"] or failure) if state["busy"] or failure else ""))
        self.reconnect.setVisible(not online and getattr(self.window, "_backend_link", None) is not None)
        updating, offline = self._flags
        eta = ""
        if fs.pending(self.data):
            left = remaining(self.data)
            eta = ("Ожидание ядра" if offline else "Идёт обновление" if updating else
                   "Ожидается повтор" if left == "00:00:00" else "Докачка через " + left)
        self.summary.setText(f"Последняя попытка · {stamp(self.data.get('last'))}    "
                             f"Полное обновление · {stamp(self.data.get('full'))}"
                             + ("    " + eta if eta else ""))

    def retry(self):
        core_status.inspect_async(True)
        link = getattr(self.window, "_backend_link", None)
        if link:
            link.probe()

    def display(self, data, updating, offline):
        if data == self.data and getattr(self, "_flags", None) == (updating, offline):
            return
        self._flags = updating, offline
        self.data = data
        ready = not updating and not offline and self.window is not None
        self.resume.setEnabled(ready and bool(fs.pending(data)))
        self.update_all.setEnabled(ready)
        self.test.setEnabled(not self.probing)
        for i, key in enumerate(fs.SOURCES):
            row = data.get("feeds", {}).get(key, {})
            state = {"ok": "Актуально", "partial": "Частично", "failed": "Ошибка"}.get(row.get("result"), "—")
            items = str(row.get("items", "—")) if row.get("ok") or row.get("total") else "—"
            if row.get("total"):
                items += "/" + str(row["total"])
            for j, text in enumerate((fs.NAMES[key], state, items, stamp(row.get("ok")), reason(row))):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text + " · Двойной щелчок для подробностей")
                self.table.setItem(i, j, cell)
        if self.toggle.isChecked():
            self.tick()

    def details(self, index, column):
        key = fs.SOURCES[index]
        row = self.data.get("feeds", {}).get(key, {})
        via = {"mirror": "Зеркало", "direct": "Напрямую"}.get(row.get("channel"), "—")
        QMessageBox.information(self, fs.NAMES[key],
                                f"Попытка · {stamp(row.get('time'))}\nУспешно · {stamp(row.get('ok'))}\n"
                                f"Источник · {via}\nПоследний запрос · {row.get('duration_ms', 0)} мс\n"
                                f"Номер попытки · {row.get('attempt', 0)}\nОшибка · {reason(row)}")

    def progress_step(self, text, done):
        self.log.append(text)
        if done:
            self.progress.hide()
            self.test.setEnabled(True)
            self.probing = False

    def probe(self):
        if self.probing:
            return
        self.probing = True
        self.test.setEnabled(False)
        self.log.clear()
        self.log.show()
        self.progress.show()

        def run():
            from updater import probe_sources
            try:
                for text in probe_sources():
                    self.probe_step.emit(text, False)
            finally:
                self.probe_step.emit("Проверка завершена. Проверялось начало ответа, без установки баз.", True)
        threading.Thread(target=run, daemon=True, name="feed-probe").start()
