"""Образцы палитр из ui.theme. Индексы совпадают с выбором темы в настройках."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QGridLayout, QHBoxLayout, QPushButton, QSizePolicy,
    QVBoxLayout, QWidget,
)

from ui import cards, theme


class _Preview(QWidget):
    def __init__(self, key):
        super().__init__()
        self.key = key
        self.setFixedHeight(56)

    def paintEvent(self, event):
        spec = theme.SPECS[theme.resolve(QApplication.instance(), self.key)]
        w = self.width()
        with QPainter(self) as paint:
            paint.setRenderHint(QPainter.RenderHint.Antialiasing)
            paint.setPen(Qt.PenStyle.NoPen)

            def rect(x, y, width, height, color, radius=2):
                paint.setBrush(QColor(color))
                paint.drawRoundedRect(x, y, width, height, radius, radius)

            rect(0, 0, w, 56, spec.window, 5)
            rect(6, 6, 44, 44, spec.base, 3)
            rect(11, 12, 34, 8, spec.highlight)
            for i, size in enumerate((29, 24, 27)):
                rect(11, 26 + 8 * i, size, 3, spec.disabled)
            rect(56, 6, w - 62, 44, spec.base, 3)
            rect(64, 13, min(60, w - 78), 4, spec.text)
            rect(64, 23, min(76, w - 78), 3, spec.disabled)
            rect(w - 46, 35, 32, 8, spec.highlight)


class ThemePicker(QWidget):
    def __init__(self, combo, badge):
        super().__init__()
        self.group = QButtonGroup(self)
        self.badge = badge
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(9)
        for i, (key, name) in enumerate(theme.THEMES):
            title = {"contrast_dark": "Контрастная тёмная", "contrast_light": "Контрастная светлая",
                     "sepia": "Сепия"}.get(key, name)
            button = QPushButton()
            button.setProperty("themeTile", True)
            button.setAccessibleName(name)
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            button.setMinimumSize(156, 109)
            box = QVBoxLayout(button)
            box.setContentsMargins(10, 9, 10, 9)
            box.addWidget(_Preview(key))
            row = QHBoxLayout()
            row.addWidget(cards.label(title, "body", True), 1)
            tick = cards.glyph("check", 18)
            tick.hide()
            button.toggled.connect(tick.setVisible)
            row.addWidget(tick)
            box.addLayout(row)
            cards.transparent_children(button)
            self.group.addButton(button, i)
            grid.addWidget(button, i // 4, i % 4)
        self.group.idClicked.connect(combo.setCurrentIndex)
        combo.currentIndexChanged.connect(self.select)
        combo.hide()

    def select(self, index):
        if index < 0:
            return
        self.group.button(index).setChecked(True)
        self.badge.setText(theme.THEMES[index][1])
