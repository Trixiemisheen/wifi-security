"""Branded navigation sidebar."""
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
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

_ICON_TYPES = {
    "Adapter Capabilities": "adapter",
    "Channel Congestion": "channels",
    "Connection Diagnostics": "diagnostics",
    "Cracker": "key",
    "Dashboard": "dashboard",
    "Fix-It Guide": "shield",
    "Live Signal Monitor": "signal",
    "Local Device Inventory": "devices",
    "Password Viewer": "lock",
    "Pentest": "target",
    "Scan Journal": "journal",
    "Scanner": "radar",
    "Settings": "settings",
    "Throughput Test": "throughput",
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
    painter.setPen(QPen(QColor(color).darker(145), 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.setBrush(Qt.NoBrush)

    path = QPainterPath()
    if glyph == "adapter":
        path.addRoundedRect(10, 9, 12, 14, 2, 2)
        for x in (7, 25):
            path.moveTo(x, 12)
            path.lineTo(10 if x < 16 else 22, 12)
            path.moveTo(x, 20)
            path.lineTo(10 if x < 16 else 22, 20)
        path.moveTo(13, 6)
        path.lineTo(13, 9)
        path.moveTo(19, 6)
        path.lineTo(19, 9)
        path.moveTo(13, 23)
        path.lineTo(13, 26)
        path.moveTo(19, 23)
        path.lineTo(19, 26)
    elif glyph == "channels":
        path.moveTo(7, 25)
        path.lineTo(25, 25)
        for x, top in ((10, 18), (16, 11), (22, 15)):
            path.moveTo(x, 25)
            path.lineTo(x, top)
    elif glyph == "diagnostics":
        path.addEllipse(7, 7, 18, 18)
        path.moveTo(12, 16)
        path.lineTo(15, 19)
        path.lineTo(21, 12)
    elif glyph == "key":
        path.addEllipse(6, 9, 13, 13)
        path.moveTo(18, 18)
        path.lineTo(26, 26)
        path.moveTo(22, 22)
        path.lineTo(25, 19)
    elif glyph == "dashboard":
        for x, y in ((7, 7), (18, 7), (7, 18), (18, 18)):
            path.addRoundedRect(x, y, 7, 7, 1.5, 1.5)
    elif glyph == "shield":
        path.moveTo(16, 5)
        path.lineTo(25, 9)
        path.lineTo(24, 18)
        path.cubicTo(23, 23, 20, 26, 16, 28)
        path.cubicTo(12, 26, 9, 23, 8, 18)
        path.lineTo(7, 9)
        path.closeSubpath()
        path.moveTo(12, 16)
        path.lineTo(15, 19)
        path.lineTo(21, 12)
    elif glyph == "signal":
        path.moveTo(6, 13)
        path.cubicTo(12, 7, 20, 7, 26, 13)
        path.moveTo(10, 17)
        path.cubicTo(14, 13, 18, 13, 22, 17)
        path.moveTo(14, 21)
        path.cubicTo(15, 20, 17, 20, 18, 21)
        path.addEllipse(14, 24, 4, 4)
    elif glyph == "devices":
        path.addRoundedRect(11, 6, 10, 8, 1.5, 1.5)
        path.addRoundedRect(5, 20, 9, 7, 1.5, 1.5)
        path.addRoundedRect(18, 20, 9, 7, 1.5, 1.5)
        path.moveTo(16, 14)
        path.lineTo(16, 17)
        path.lineTo(9, 17)
        path.lineTo(9, 20)
        path.moveTo(16, 17)
        path.lineTo(23, 17)
        path.lineTo(23, 20)
    elif glyph == "lock":
        path.addRoundedRect(7, 14, 18, 13, 2, 2)
        path.moveTo(11, 14)
        path.lineTo(11, 11)
        path.cubicTo(11, 4, 21, 4, 21, 11)
        path.lineTo(21, 14)
        path.moveTo(16, 18)
        path.lineTo(16, 23)
    elif glyph == "target":
        path.addEllipse(6, 6, 20, 20)
        path.addEllipse(11, 11, 10, 10)
        path.moveTo(16, 4)
        path.lineTo(16, 11)
        path.moveTo(16, 21)
        path.lineTo(16, 28)
        path.moveTo(4, 16)
        path.lineTo(11, 16)
        path.moveTo(21, 16)
        path.lineTo(28, 16)
    elif glyph == "journal":
        path.moveTo(9, 6)
        path.lineTo(20, 6)
        path.lineTo(24, 10)
        path.lineTo(24, 26)
        path.lineTo(9, 26)
        path.closeSubpath()
        path.moveTo(19, 6)
        path.lineTo(19, 11)
        path.lineTo(24, 11)
        for y in (16, 20, 24):
            path.moveTo(12, y)
            path.lineTo(20, y)
    elif glyph == "radar":
        path.addEllipse(6, 6, 20, 20)
        path.moveTo(16, 16)
        path.lineTo(23, 9)
        path.moveTo(16, 9)
        path.lineTo(16, 16)
        path.lineTo(23, 16)
        path.moveTo(8, 16)
        path.lineTo(10, 16)
        path.moveTo(16, 24)
        path.lineTo(16, 22)
    elif glyph == "settings":
        path.addEllipse(12, 12, 8, 8)
        for x1, y1, x2, y2 in (
            (16, 5, 16, 10),
            (16, 22, 16, 27),
            (5, 16, 10, 16),
            (22, 16, 27, 16),
            (8, 8, 11, 11),
            (21, 21, 24, 24),
            (21, 11, 24, 8),
            (8, 24, 11, 21),
        ):
            path.moveTo(x1, y1)
            path.lineTo(x2, y2)
    elif glyph == "throughput":
        path.moveTo(6, 11)
        path.lineTo(23, 11)
        path.lineTo(19, 7)
        path.moveTo(23, 11)
        path.lineTo(19, 15)
        path.moveTo(26, 21)
        path.lineTo(9, 21)
        path.lineTo(13, 17)
        path.moveTo(9, 21)
        path.lineTo(13, 25)

    painter.drawPath(path)
    painter.end()
    return QIcon(pixmap)


class Sidebar(QWidget):
    currentRowChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("navigation_panel")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setMinimumWidth(72)
        self.setMaximumWidth(244)
        self._compact = False

        layout = QVBoxLayout(self)
        self._layout = layout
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
        brand_copy = QWidget()
        brand_copy.setObjectName("brand_copy")
        brand_copy.setLayout(brand_text)
        self._brand_copy = brand_copy
        brand.addWidget(brand_copy, 1)
        layout.addLayout(brand)

        section_label = QLabel("YOUR TOOLKIT")
        section_label.setObjectName("eyebrow")
        section_label.setContentsMargins(4, 12, 0, 0)
        self._section_label = section_label
        layout.addWidget(section_label)

        self.navigation = QListWidget()
        self.navigation.setObjectName("sidebar")
        self.navigation.setIconSize(QSize(32, 32))
        self.navigation.setSpacing(2)
        self.navigation.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.navigation.setAccessibleName("Main navigation")
        for index, (name, shortcut) in enumerate(PAGES):
            item = QListWidgetItem(
                _navigation_icon(_ICON_TYPES[name], _ICON_COLORS[index % len(_ICON_COLORS)]),
                name,
            )
            item.setData(Qt.AccessibleTextRole, name)
            item.setToolTip(f"{name} ({shortcut})" if shortcut else name)
            self.navigation.addItem(item)
        self.navigation.currentRowChanged.connect(self.currentRowChanged)
        layout.addWidget(self.navigation, 1)

        privacy = QLabel("●  LOCAL-FIRST\nYour network data stays on this device.")
        privacy.setObjectName("privacy_badge")
        privacy.setWordWrap(True)
        self._privacy_label = privacy
        layout.addWidget(privacy)
        self.set_compact(False)

    def set_compact(self, compact):
        if self._compact == compact:
            return
        self._compact = compact
        self._layout.setContentsMargins(
            8 if compact else 15,
            20,
            8 if compact else 15,
            16,
        )
        self.setMaximumWidth(80 if compact else 244)
        self._brand_copy.setVisible(not compact)
        self._section_label.setVisible(not compact)
        self._privacy_label.setVisible(not compact)

    def item(self, row):
        return self.navigation.item(row)

    def count(self):
        return self.navigation.count()

    def setCurrentRow(self, row):
        self.navigation.setCurrentRow(row)

    def currentRow(self):
        return self.navigation.currentRow()
