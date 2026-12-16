"""Overview page: platform, privileges, tool availability, capability matrix."""
import os
import subprocess
import sys
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.config import REPORTS_DIR, TOOL_VERSION
from wifisec.core.scanner import IS_WINDOWS, get_wifi_interfaces
from wifisec.core.toolchain import (
    INSTALL_HINTS,
    LINUX_TOOLS,
    WINDOWS_TOOLS,
    ensure_tools_dir,
    tool_report,
)
from wifisec.services import settings as settings_service
from wifisec.services.admin_check import is_admin, privilege_warning
from wifisec.services.elevation import (
    ElevationError,
    elevation_supported,
    launch_elevated,
)
from wifisec.ui.workers import HealthReportWorker


class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 22)
        layout.setSpacing(14)

        self.warning = QLabel(privilege_warning())
        self.warning.setObjectName("banner")
        self.warning.setVisible(bool(privilege_warning()))
        layout.addWidget(self.warning)

        hero = QFrame()
        hero.setObjectName("dashboard_hero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(20, 17, 20, 17)
        hero_text = QVBoxLayout()
        hero_text.setSpacing(5)
        welcome = QLabel("Your Wi-Fi, made visible.")
        welcome.setObjectName("hero_title")
        welcome_copy = QLabel(
            "A local-first workspace to understand and improve the security "
            "of the networks around you."
        )
        welcome_copy.setObjectName("hero_copy")
        welcome_copy.setWordWrap(True)
        hero_text.addWidget(welcome)
        hero_text.addWidget(welcome_copy)
        hero_layout.addLayout(hero_text, 1)
        version = QLabel(f"VERSION  {TOOL_VERSION}")
        version.setObjectName("eyebrow")
        version.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        hero_layout.addWidget(version)
        layout.addWidget(hero)

        overview = QHBoxLayout()
        overview.setSpacing(14)
        box = QGroupBox("System")
        self.form = QFormLayout(box)
        self.host_label = QLabel()
        self.admin_label = QLabel()
        self.mode_label = QLabel()
        self.mode_label.setWordWrap(True)
        self.form.addRow("Interfaces:", self.host_label)
        self.form.addRow("Admin/root:", self.admin_label)
        self.form.addRow("Mode:", self.mode_label)
        overview.addWidget(box, 1)

        self.tools_box = QGroupBox("Capabilities")
        self.tools_layout = QFormLayout(self.tools_box)
        overview.addWidget(self.tools_box, 1)
        layout.addLayout(overview)

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        open_tools = QPushButton("Open tools folder")
        open_tools.clicked.connect(self.open_tools_folder)
        self.health_report_button = QPushButton("Create Wi-Fi health report")
        self.health_report_button.setProperty("variant", "primary")
        self.health_report_button.clicked.connect(self.create_health_report)
        self.elevate_button = QPushButton()
        self.elevate_button.clicked.connect(self.run_elevated)
        buttons.addWidget(refresh)
        buttons.addWidget(open_tools)
        buttons.addWidget(self.health_report_button)
        buttons.addWidget(self.elevate_button)
        buttons.addStretch()
        layout.addLayout(buttons)

        self.health_report_status = QLabel(
            "The health report uses a fresh local scan and omits network identifiers."
        )
        self.health_report_status.setWordWrap(True)
        layout.addWidget(self.health_report_status)

        hint = QLabel(
            "Windows design: capture on Windows (netsh trace, experimental) or import "
            "captures from Linux/phone, then crack natively with hashcat (GPU) and "
            "auto-install the WLAN profile. Drop .exe builds into tools/ and they are "
            "detected automatically.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        layout.addStretch()

        self.refresh()

    def create_health_report(self):
        if self.worker and self.worker.isRunning():
            return
        interfaces = get_wifi_interfaces()
        preferred = settings_service.load_settings()["default_interface"]
        interface = preferred if preferred in interfaces else (
            interfaces[0] if interfaces else None
        )
        filename = f"wifi_health_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Wi-Fi health report",
            os.path.join(REPORTS_DIR, filename),
            "Text files (*.txt)",
        )
        if not path:
            return

        self.health_report_button.setEnabled(False)
        self.health_report_status.setText("Collecting local Wi-Fi health details...")
        self.worker = HealthReportWorker(interface)
        self.worker.finished_ok.connect(
            lambda report: self.save_health_report(path, report)
        )
        self.worker.failed.connect(self.on_health_report_error)
        self.worker.finished.connect(self.on_health_report_done)
        self.worker.start()

    def save_health_report(self, path, report):
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as report_file:
                report_file.write(report)
        except OSError as error:
            self.health_report_status.setText("Could not save the health report.")
            QMessageBox.critical(
                self, "Could not save report", f"Could not save the report:\n{error}"
            )
            return
        self.health_report_status.setText(f"Health report saved locally: {path}")
        QMessageBox.information(
            self,
            "Health report saved",
            f"The report was saved locally:\n{path}\n\n"
            "Network names, BSSIDs, gateway addresses, and DNS server addresses "
            "are omitted.",
        )

    def on_health_report_error(self, details):
        self.health_report_status.setText("Could not collect the health report.")
        QMessageBox.critical(self, "Health report failed", details)

    def on_health_report_done(self):
        self.health_report_button.setEnabled(True)
        self.health_report_button.setText("Create Wi-Fi health report")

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
                lbl.setObjectName("tool_available")
                lbl.setToolTip(path)
            else:
                lbl = QLabel(f"✘ {name} — {INSTALL_HINTS.get(name, 'install it')}")
                lbl.setObjectName("tool_missing")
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