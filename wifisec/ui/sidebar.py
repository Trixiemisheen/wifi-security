"""Navigation sidebar."""
from PySide6.QtWidgets import QListWidget, QListWidgetItem

PAGES = [
    ("Dashboard", "Ctrl+1"),
    ("Scanner", "Ctrl+2"),
    ("Connection Diagnostics", "Ctrl+3"),
    ("Adapter Capabilities", "Ctrl+4"),
    ("Channel Congestion", "Ctrl+5"),
    ("Local Device Inventory", "Ctrl+6"),
    ("Throughput Test", "Ctrl+7"),
    ("Live Signal Monitor", "Ctrl+8"),
    ("Scan Journal", "Ctrl+9"),
    ("Fix-It Guide", ""),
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
