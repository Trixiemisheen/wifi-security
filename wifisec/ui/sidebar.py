"""Branded navigation sidebar."""
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.config import TOOL_NAME

PAGES = [
    ("Adapter Capabilities", "Ctrl+1"),
    ("Channel Congestion", "Ctrl+2"),
    ("Connection Diagnostics", "Ctrl+3"),
    ("Cracker", ""),
    ("Dashboard", "Ctrl+4"),
    ("Fix-It Guide", ""),
    ("Live Signal Monitor", "Ctrl+5"),
    ("Local Device Inventory", "Ctrl+6"),
    ("Password Viewer", ""),
    ("Pentest", ""),
    ("Scan Journal", "Ctrl+7"),
    ("Scanner", "Ctrl+8"),
    ("Settings", ""),
    ("Throughput Test", "Ctrl+9"),
]

_ICON_GLYPHS = {
    "Adapter Capabilities": "AD",
    "Channel Congestion": "CH",
    "Connection Diagnostics": "DI",
    "Cracker": "CR",
    "Dashboard": "DB",
    "Fix-It Guide": "FX",
    "Live Signal Monitor": "SG",
    "Local Device Inventory": "DV",
    "Password Viewer": "PW",
    "Pentest": "PT",
    "Scan Journal": "JR",
    "Scanner": "SC",
    "Settings": "ST",
    "Throughput Test": "TP",
}

_ICON_COLORS = (
    "#5eead4",
    "#60a5fa",
    "#a78bfa",
    "#fb7185",
    "#34d399",
    "#fbbf24",
    "#38bdf8",
)


def _navigation_icon(glyph, color):
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor(color).lighter(165))
    painter.drawRoundedRect(1, 1, 30, 30, 9, 9)
    painter.setPen(QColor(color).darker(125))
    painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
    painter.drawText(pixmap.rect(), Qt.AlignCenter, glyph)
    painter.end()
    return QIcon(pixmap)


class Sidebar(QWidget):
    currentRowChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("navigation_panel")
        self.setFixedWidth(244)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 20, 15, 16)
        layout.setSpacing(12)

        brand = QHBoxLayout()
        brand.setSpacing(11)
        mark = QLabel("⌁")
        mark.setObjectName("brand_mark")
        mark.setAlignment(Qt.AlignCenter)
        mark.setFixedSize(42, 42)
        brand.addWidget(mark)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        brand_name = QLabel(TOOL_NAME)
        brand_name.setStyleSheet("font-size: 13px; font-weight: 750;")
        brand_tagline = QLabel("WIRELESS SECURITY")
        brand_tagline.setObjectName("eyebrow")
        brand_text.addWidget(brand_name)
        brand_text.addWidget(brand_tagline)
        brand.addLayout(brand_text, 1)
        layout.addLayout(brand)

        section_label = QLabel("YOUR TOOLKIT")
        section_label.setObjectName("eyebrow")
        section_label.setContentsMargins(4, 12, 0, 0)
        layout.addWidget(section_label)

        self.navigation = QListWidget()
        self.navigation.setObjectName("sidebar")
        self.navigation.setIconSize(QSize(32, 32))
        self.navigation.setSpacing(2)
        self.navigation.setAccessibleName("Main navigation")
        for index, (name, shortcut) in enumerate(PAGES):
            item = QListWidgetItem(
                _navigation_icon(_ICON_GLYPHS[name], _ICON_COLORS[index % len(_ICON_COLORS)]),
                name,
            )
            item.setData(Qt.AccessibleTextRole, name)
            if shortcut:
                item.setToolTip(f"{name} ({shortcut})")
            self.navigation.addItem(item)
        self.navigation.currentRowChanged.connect(self.currentRowChanged)
        layout.addWidget(self.navigation, 1)

        privacy = QLabel("●  LOCAL-FIRST\nYour network data stays on this device.")
        privacy.setObjectName("privacy_badge")
        privacy.setWordWrap(True)
        layout.addWidget(privacy)

    def item(self, row):
        return self.navigation.item(row)

    def count(self):
        return self.navigation.count()

    def setCurrentRow(self, row):
        self.navigation.setCurrentRow(row)

    def currentRow(self):
        return self.navigation.currentRow()
