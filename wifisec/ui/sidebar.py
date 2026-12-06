"""Navigation sidebar."""
from PySide6.QtWidgets import QListWidget, QListWidgetItem

PAGES = [
    ("Dashboard", "Ctrl+1"),
    ("Scanner", "Ctrl+2"),
    ("Scan Journal", "Ctrl+3"),
    ("Password Viewer", "Ctrl+4"),
    ("Pentest", "Ctrl+5"),
    ("Cracker", "Ctrl+6"),
    ("Settings", "Ctrl+7"),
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
