"""Navigation sidebar."""
from PySide6.QtWidgets import QListWidget, QListWidgetItem

PAGES = [
    ("Dashboard", "Ctrl+1"),
    ("Scanner", "Ctrl+2"),
    ("Connection Diagnostics", "Ctrl+3"),
    ("Scan Journal", "Ctrl+4"),
    ("Fix-It Guide", "Ctrl+5"),
    ("Password Viewer", "Ctrl+6"),
    ("Pentest", "Ctrl+7"),
    ("Cracker", "Ctrl+8"),
    ("Settings", "Ctrl+9"),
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
