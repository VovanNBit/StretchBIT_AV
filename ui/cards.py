"""Общие элементы страниц в стиле «Защиты». Цвета вычисляются из палитры Qt."""
from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (
    QApplication, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton, QScrollArea,
    QSizePolicy, QVBoxLayout, QWidget,
)

from ui.icons import icon
from ui.protection_page import STYLE, _card, _label

EXTRA = """
    QGroupBox[section="true"] { background:palette(base); border:1px solid __BORDER__; border-radius:12px; }
    QGroupBox[section="true"] QLabel { background:transparent; border:none; }
    QGroupBox[section="true"] QLabel[role="badge"] { background:palette(alternate-base); }
    QGroupBox[section="true"] QComboBox, QGroupBox[section="true"] QAbstractSpinBox {
        background:palette(button); border:1px solid __FIELD__; border-radius:7px; }
    QGroupBox[section="true"] QComboBox::drop-down { width:26px; border:none; }
    QGroupBox[section="true"] QAbstractSpinBox {
        padding:5px 7px; min-width:26px; qproperty-alignment:AlignCenter; }
    QGroupBox[section="true"] QAbstractSpinBox QLineEdit { background:transparent; padding:0; border:none; }
    QGroupBox[section="true"] QAbstractSpinBox::up-button, QGroupBox[section="true"] QAbstractSpinBox::down-button {
        subcontrol-origin:border; width:26px; border:none; }
    QGroupBox[section="true"] QAbstractSpinBox::up-button { subcontrol-position:top right; }
    QGroupBox[section="true"] QAbstractSpinBox::down-button { subcontrol-position:bottom right; }
    QGroupBox[section="true"] QComboBox::down-arrow, QGroupBox[section="true"] QAbstractSpinBox::down-arrow {
        image:url("__ASSETS__/chevron-down.svg"); width:13px; height:11px; }
    QGroupBox[section="true"] QAbstractSpinBox::up-arrow {
        image:url("__ASSETS__/chevron-up.svg"); width:13px; height:11px; }
    QGroupBox[section="true"] QComboBox:hover, QGroupBox[section="true"] QAbstractSpinBox:hover {
        border-color:palette(link); }
    QGroupBox[section="true"] QComboBox:focus, QGroupBox[section="true"] QAbstractSpinBox:focus {
        border-color:palette(highlight); }
    QGroupBox[section="true"] QComboBox:disabled, QGroupBox[section="true"] QAbstractSpinBox:disabled {
        background:palette(alternate-base); color:palette(placeholder-text); border-color:__BORDER__; }
    QGroupBox#groupAccess { background:transparent; border:none; }
    QPushButton[themeTile="true"] { padding:0; border-radius:7px; background:palette(window); }
    QPushButton[themeTile="true"]:checked { border:2px solid palette(highlight); }
    QFrame[card="true"] QLabel[role="badge"] { background:palette(alternate-base); }
    QLabel[role="value"] { font-size:10pt; font-weight:600; }
    QLabel[role="number"] { font-size:14pt; font-weight:600; }
    QLabel[role="body"] { font-size:10pt; }
    QLabel[role="desc"] { font-size:10pt; color:__MUTED__; }
    QFrame[role="inset"] { background:palette(window); border:1px solid __BORDER__; border-radius:8px; }
    QFrame[role="inset"] QLabel { border:none; background:transparent; }
    QPushButton[primary="true"]:disabled { background:palette(button); color:palette(placeholder-text); }
    QPushButton[tile="true"] { padding:0; background:palette(window); border:1px solid __BORDER__; border-radius:8px; }
    QPushButton[tile="true"]:hover, QPushButton[tile="true"]:focus, QPushButton[tile="true"]:checked {
        border:1px solid palette(highlight); background:palette(alternate-base); }
    QPushButton[tile="true"] QLabel { background:transparent; border:none; }
    QPushButton[link="true"] { padding:3px 0; color:palette(link); border:none; background:transparent; }
    QPushButton[link="true"]:hover, QPushButton[link="true"]:focus { text-decoration:underline; }
    QCheckBox { spacing:7px; }
    QCheckBox::indicator:unchecked { width:13px; height:13px; border:1px solid __MUTED__;
        background:palette(window); border-radius:3px; }
    QCheckBox::indicator:unchecked:disabled { border-color:__BORDER__; }
    QCheckBox::indicator:checked { width:13px; height:13px; border:1px solid #1972d9;
        border-radius:3px; background:#1972d9; image:url("__ASSETS__/check.svg"); }
    QCheckBox::indicator:checked:disabled { background:#687888; border-color:#687888; }
    QTabWidget::pane { border:0; border-top:1px solid __BORDER__; top:-1px; }
    QTabBar::tab { background:transparent; color:__MUTED__; padding:8px 12px 10px; border:0;
                    border-bottom:2px solid transparent; }
    QTabBar::tab:selected { border-bottom-color:palette(highlight); color:palette(text); font-weight:600; }
    QTabBar::tab:hover { color:palette(link); }
    QTableWidget, QTreeWidget { background:palette(base); alternate-background-color:palette(alternate-base);
        border:1px solid __BORDER__; border-radius:7px; gridline-color:transparent; outline:none; }
    QTableWidget::item, QTreeWidget::item { padding:5px 6px; border:0; }
    QTreeWidget::item:selected, QTableWidget::item:selected {
        background:palette(highlight); color:palette(highlighted-text); }
    QHeaderView { background:transparent; border:0; }
    QHeaderView::section { padding:8px 6px; border:0; border-bottom:1px solid __BORDER__;
                            background:palette(window); color:__MUTED__; font-weight:600; }
    QFrame[line="true"] { background:__BORDER__; border:0; }
    QFrame[drop="true"] { background:palette(base); border:1px dashed palette(link); border-radius:12px; }
    QFrame[drop="true"] QLabel { background:transparent; border:none; }
    QComboBox { padding-right:20px; }
"""


def stylesheet(palette):
    text, base = palette.windowText().color(), palette.base().color()

    def mix(weight):
        return QColor(*(round(a * weight + b * (1 - weight))
                        for a, b in zip(text.getRgb()[:3], base.getRgb()[:3]))).name()

    sheet = (STYLE + EXTRA).replace("__MUTED__", mix(.75)).replace("__BORDER__", mix(.2))
    sheet = sheet.replace("__FIELD__", mix(.36))
    sheet = sheet.replace("__ASSETS__", (Path(__file__).parent / "assets").as_posix())
    dark = base.lightness() < 128
    for role, color in (("good", "#71cf96" if dark else "#18703b"),
                        ("warn", "#e6b45e" if dark else "#945700"),
                        ("bad", "#ff908a" if dark else "#ac2525"),
                        ("info", palette.color(QPalette.ColorRole.Link).name())):
        c = QColor(color)
        rgb = f"{c.red()}, {c.green()}, {c.blue()}"
        sheet += f"""
        QLabel[tone="{role}"] {{ color:{color}; }}
        QFrame[banner="{role}"] {{ background:rgba({rgb},0.09); border:1px solid rgba({rgb},0.35);
                                  border-radius:12px; }}
        QFrame[banner="{role}"] QLabel {{ background:transparent; border:none; }}
        QFrame[banner="{role}"] QLabel[role="headline"] {{ color:{color}; font-size:15pt; font-weight:600; }}
        """
    return sheet


def style(widget):
    widget.setProperty("cardStyle", True)
    widget.setStyleSheet(stylesheet(QApplication.palette()))


def tone(widget, value, key="tone"):
    if widget.property(key) != value:
        widget.setProperty(key, value)
        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()


def layout(widget, title="", action=None):
    style(widget)
    box = QVBoxLayout(widget)
    box.setContentsMargins(20, 12, 20, 16)
    box.setSpacing(12)
    if title:
        header = QHBoxLayout()
        header.addWidget(label(title, "pageTitle"))
        header.addStretch()
        if action is not None:
            header.addWidget(action)
        box.addLayout(header)
    return box


def scroll(widget):
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setWidget(widget)
    return area


def label(text="", role="", wrap=False):
    item = _label(text, role, wrap)
    item.setTextFormat(Qt.TextFormat.PlainText)
    return item


def glyph(name, size=20, color="#4196ef"):
    item = QLabel()
    item.setFixedSize(size, size)
    item.setPixmap(icon(name, color, size).pixmap(size, size))
    return item


def button(text, picture="", *, primary=False):
    item = QPushButton(text)
    item.setMinimumHeight(34)
    if primary:
        item.setProperty("primary", True)
    if picture:
        item.setIcon(icon(picture, "#ffffff" if primary else "#8199b3"))
        item.setIconSize(QSize(16, 16))
    return item


def search(prompt):
    field = QLineEdit()
    field.setPlaceholderText(prompt)
    field.setClearButtonEnabled(True)
    field.setMinimumHeight(34)
    field.addAction(icon("search", "#8199b3"), QLineEdit.ActionPosition.LeadingPosition)
    return field


def line():
    rule = QFrame()
    rule.setProperty("line", True)
    rule.setFixedHeight(1)
    return rule


def card(title, badge=None):
    frame, body, header = _card(title)
    if badge is not None:
        header.addWidget(label(badge, "badge") if isinstance(badge, str) else badge)
    return frame, body, header


def transparent_children(button):
    for child in button.findChildren(QWidget):
        child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)


class Banner(QFrame):
    def __init__(self, action=None):
        super().__init__()
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        row = QHBoxLayout(self)
        row.setContentsMargins(18, 12, 18, 12)
        row.setSpacing(16)
        self.image = QLabel()
        self.image.setFixedSize(40, 40)
        row.addWidget(self.image)
        column = QVBoxLayout()
        column.setSpacing(4)
        self.title = label("", "headline")
        self.detail = label("", "hint", True)
        column.addWidget(self.title)
        column.addWidget(self.detail)
        row.addLayout(column, 1)
        if action is not None:
            action.setMinimumHeight(38)
            row.addWidget(action)

    def set_state(self, title, detail, state, picture):
        self.title.setText(title)
        self.detail.setText(detail)
        color = {"good": "#42aa72", "warn": "#dd992b", "bad": "#e8645f", "info": "#4196ef"}[state]
        self.image.setPixmap(icon(picture, color, 36).pixmap(36, 36))
        tone(self, state, "banner")
        self.title.style().unpolish(self.title)
        self.title.style().polish(self.title)
