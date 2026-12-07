"""Navigation sidebar."""
from PySide6.QtWidgets import QListWidget, QListWidgetItem

PAGES = [
    ("Dashboard", "Ctrl+1"),
    ("Scanner", "Ctrl+2"),
    ("Connection Diagnostics", "Ctrl+3"),
    ("Channel Congestion", "Ctrl+4"),
    ("Local Device Inventory", "Ctrl+5"),
    ("Throughput Test", "Ctrl+6"),
    ("Live Signal Monitor", "Ctrl+7"),
    ("Scan Journal", "Ctrl+8"),
    ("Fix-It Guide", "Ctrl+9"),
    ("Password Viewer", ""),
    ("Pentest", ""),
    ("Cracker", ""),
    ("Settings", ""),
]


class Sidebar(QListWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("sidebar")
        for name, _shortcut in PAGES:
            QListWidgetItem(name, self)
        self.currentRowChanged.connect(self._noop)

    @staticmethod
    def _noop(_):
        pass
