"""Overview page: platform, privileges, tool availability, capability matrix."""
import os
import subprocess
import sys

from PySide6.QtWidgets import (
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.config import TOOL_NAME, TOOL_VERSION
from wifisec.core.scanner import IS_WINDOWS, get_wifi_interfaces
from wifisec.core.toolchain import (
    INSTALL_HINTS,
    LINUX_TOOLS,
    WINDOWS_TOOLS,
    ensure_tools_dir,
    tool_report,
)
from wifisec.services.admin_check import is_admin, privilege_warning
from wifisec.services.elevation import (
    ElevationError,
    elevation_supported,
    launch_elevated,
)


class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        title = QLabel(f"{TOOL_NAME} v{TOOL_VERSION}")
        title.setObjectName("page_title")
        layout.addWidget(title)

        self.warning = QLabel(privilege_warning())
        self.warning.setObjectName("banner")
        self.warning.setVisible(bool(privilege_warning()))
        layout.addWidget(self.warning)

        box = QGroupBox("System")
        self.form = QFormLayout(box)
        self.host_label = QLabel()
        self.admin_label = QLabel()
        self.mode_label = QLabel()
        self.mode_label.setWordWrap(True)
        self.form.addRow("Interfaces:", self.host_label)
        self.form.addRow("Admin/root:", self.admin_label)
        self.form.addRow("Mode:", self.mode_label)
        layout.addWidget(box)

        self.tools_box = QGroupBox("Capabilities")
        self.tools_layout = QFormLayout(self.tools_box)
        layout.addWidget(self.tools_box)

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        open_tools = QPushButton("Open tools folder")
        open_tools.clicked.connect(self.open_tools_folder)
        self.elevate_button = QPushButton()
        self.elevate_button.clicked.connect(self.run_elevated)
        buttons.addWidget(refresh)
        buttons.addWidget(open_tools)
        buttons.addWidget(self.elevate_button)
        buttons.addStretch()
        layout.addLayout(buttons)

        hint = QLabel(
            "Windows design: capture on Windows (netsh trace, experimental) or import "
            "captures from Linux/phone, then crack natively with hashcat (GPU) and "
            "auto-install the WLAN profile. Drop .exe builds into tools/ and they are "
            "detected automatically.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        layout.addStretch()

        self.refresh()

    def refresh(self):
        ifaces = get_wifi_interfaces()
        self.host_label.setText(", ".join(ifaces) or "None found")
        elevated = is_admin()
        self.admin_label.setText("Yes" if elevated else "No")
        self.elevate_button.setEnabled(not elevated and elevation_supported())
        if elevated:
            self.elevate_button.setText("Already running elevated")
        elif elevation_supported():
            self.elevate_button.setText("Run as Administrator / root")
        else:
            self.elevate_button.setText("Elevation unavailable on this OS")
        if IS_WINDOWS:
            self.mode_label.setText(
                "Windows: scan, saved keys, open/stored-profile takeover, native "
                "GPU cracking, profile install + connect. Monitor-mode capture: "
                "experimental (passive only).")
        else:
            self.mode_label.setText("Linux: full capture + crack + connect pipeline.")

        while self.tools_layout.rowCount():
            self.tools_layout.removeRow(0)
        report = tool_report(WINDOWS_TOOLS if IS_WINDOWS else LINUX_TOOLS)
        for name, path in report.items():
            if path:
                lbl = QLabel(f"✔ {os.path.basename(path)}")
                lbl.setStyleSheet("color: #7de87d;")
                lbl.setToolTip(path)
            else:
                lbl = QLabel(f"✘ {name} — {INSTALL_HINTS.get(name, 'install it')}")
                lbl.setStyleSheet("color: #ff6b6b;")
            self.tools_layout.addRow(name, lbl)

    def open_tools_folder(self):
        path = ensure_tools_dir()
        try:
            if IS_WINDOWS:
                os.startfile(path)  # noqa: S606
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError:
            pass

    def run_elevated(self):
        if is_admin():
            self.refresh()
            return
        answer = QMessageBox.question(
            self,
            "Run with elevated privileges",
            "The operating system will request administrator/root authorization. "
            "A separate elevated app window will open; this window stays open. "
            "Enter credentials only in the OS prompt. WiFi Security Suite never "
            "asks for or stores your administrator password.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            launch_elevated()
        except ElevationError as error:
            QMessageBox.warning(self, "Could not run elevated", str(error))
            return
        QMessageBox.information(
            self,
            "Authorization requested",
            "The OS authorization prompt has been requested. If authorization "
            "succeeds, a separate elevated instance will open.",
        )