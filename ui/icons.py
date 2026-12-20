"""Векторные значки страниц StretchBIT для обычного и повышенного DPI."""
from functools import lru_cache

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_PATHS = {
    "folder": "M2 7V5a1 1 0 0 1 1-1h6l2 3h10a1 1 0 0 1 1 1v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7Zm0 3h20",
    "file": "M6 2h8l5 5v14H5V2h1m8 0v6h5M9 12h6M9 16h6",
    "search": "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
    "shield": "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5l8-3Zm-4 9 3 3 5-5",
    "lock": "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2",
    "globe": "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M2 12h20M12 2c5 4 5 16 0 20-5-4-5-16 0-20",
    "network": "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
    "list": "M8 5h12M8 12h12M8 19h12M3 5h.2M3 12h.2M3 19h.2",
    "pulse": "M2 12h5l3-9 4 18 3-9h5",
    "drive": "M4 5h16l2 10H2L4 5ZM2 15v4h20v-4M17 17h1",
    "refresh": "M20 5v6h-6M4 19v-6h6M20 11a8 8 0 0 0-14-4M4 13a8 8 0 0 0 14 4",
    "chip": "M5 5h14v14H5zM9 9h6v6H9zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3",
    "box": "M3 5h18v5H3zM5 10v10h14V10M10 14h4",
    "ext": "M4 5h5a3 3 0 1 1 6 0h4v5a3 3 0 1 0 0 6v4h-5a3 3 0 0 0-6 0H4v-5a3 3 0 0 0 0-6z",
    "up": "M12 20V4m-7 7 7-7 7 7",
    "usb": "M12 18V3M9 6l3-3 3 3M5 9v4l7 4 7-6V8M5 8a1 1 0 1 1-.01 0M18 6h2v2h-2zM14 20a2 2 0 1 1-4 0 2 2 0 1 1 4 0",
    "play": "M6 4l13 8-13 8z",
    "link": "M10 13.5a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-2 2M14 10.5a4 4 0 0 0-6 0l-4 4a4 4 0 0 0 6 6l2-2",
    "key": "M21 7a5 5 0 1 1-10 0 5 5 0 0 1 10 0ZM12 11 3 20M5 18l3 3M8 15l2 2",
    "tool": "M14 4a6 6 0 0 0-3 8L3 19a1.5 1.5 0 0 0 2 2l8-8a6 6 0 0 0 8-7l-4 4-4-4 3-3Z",
    "clock": "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 6v6l4 2",
    "undo": "M3 4v6h6M3 10a9 9 0 1 1 1 8M12 7v5l4 2",
    "check": "M4 12l5 5L20 6",
    "warning": "M12 3 2 21h20L12 3Zm0 6v5m0 3v.2",
    "db": "M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0M4 6v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0",
    "monitor": "M3 4h18v13H3zM9 21h6m-3-4v4M7 11h2l2-4 2 7 2-3h2",
    "window": "M3 4h18v16H3zM3 9h18M8 9v11",
    "open": "M14 3h7v7M21 3 10 14M10 5H4v15h15v-6",
    "terminal": "M3 4h18v16H3zM7 9l3 3-3 3m6 0h4",
    "scan": "M3 8V4h5M16 4h5v4M21 16v4h-5M8 20H3v-4M3 12h18",
    "comment": "M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-5 3v-3a2 2 0 0 1-1-2V6a2 2 0 0 1 2-2ZM7 9h10M7 13h7",
    "heart": "M12 20.5 3.9 12.4C-1.6 6.8 6.1-.7 11.6 4.9l.4.4.4-.4C17.9-.7 25.6 6.8 20.1 12.4Z",
}


@lru_cache(maxsize=128)
def icon(name: str, color: str = "#4196ef", size: int = 18) -> QIcon:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
           f'<path d="{_PATHS[name]}" fill="none" stroke="{color}" stroke-width="1.75" '
           'stroke-linecap="round" stroke-linejoin="round"/></svg>')
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    pixmap = QPixmap(2 * size, 2 * size)
    pixmap.fill(Qt.GlobalColor.transparent)
    with QPainter(pixmap) as painter:
        renderer.render(painter)
    pixmap.setDevicePixelRatio(2)
    return QIcon(pixmap)
