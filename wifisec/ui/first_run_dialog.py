"""One-time setup overview shown on the first application launch."""
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from wifisec.core.toolchain import ensure_tools_dir


class FirstRunDialog(QDialog):
    def __init__(self, interfaces, elevated, tools, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Welcome to Wi-Fi Security Suite")
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Here is a quick check of this computer's Wi-Fi setup. "
            "You can review these details later on the Dashboard."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        system_box = QGroupBox("System")
        system_form = QFormLayout(system_box)
        interface_text = ", ".join(interfaces) if interfaces else "No Wi-Fi interface found"
        self.interfaces_label = QLabel(interface_text)
        self.interfaces_label.setWordWrap(True)
        self.privilege_label = QLabel(
            "Administrator/root" if elevated else "Standard user"
        )
        system_form.addRow("Detected interfaces:", self.interfaces_label)
        system_form.addRow("Current privileges:", self.privilege_label)
        layout.addWidget(system_box)

        tools_box = QGroupBox("Optional tools")
        tools_layout = QVBoxLayout(tools_box)
        self.tools_label = QLabel(self._format_tools(tools))
        self.tools_label.setWordWrap(True)
        tools_layout.addWidget(self.tools_label)
        layout.addWidget(tools_box)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.button(QDialogButtonBox.Ok).setText("Get started")
        buttons.accepted.connect(self.accept)
        self.open_tools_button = QPushButton("Open tools folder")
        self.open_tools_button.clicked.connect(self.open_tools_folder)
        buttons.addButton(self.open_tools_button, QDialogButtonBox.ActionRole)
        layout.addWidget(buttons)

    @staticmethod
    def _format_tools(tools):
        if not tools:
            return "No optional tools are configured for this platform."
        return "\n".join(
            f"{name}: {'Available' if path else 'Not found'}"
            for name, path in tools.items()
        )

    def open_tools_folder(self):
        try:
            path = ensure_tools_dir()
        except OSError as error:
            QMessageBox.warning(self, "Could not open tools folder", str(error))
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
            QMessageBox.warning(
                self,
                "Could not open tools folder",
                f"The tools folder could not be opened:\n{path}",
            )
