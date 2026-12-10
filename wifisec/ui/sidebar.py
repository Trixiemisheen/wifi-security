"""Navigation sidebar."""
from PySide6.QtWidgets import QListWidget, QListWidgetItem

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
