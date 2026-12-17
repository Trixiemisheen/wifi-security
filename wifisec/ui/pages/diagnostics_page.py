"""Local wireless-link and connectivity diagnostics."""
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core import scanner
from wifisec.services import settings as settings_service
from wifisec.ui.workers import DiagnosticsWorker

DETAILS = (
    ("Link status", "connection"),
    ("SSID", "ssid"),
    ("Access point", "bssid"),
    ("Signal", "signal"),
    ("Radio / band", "radio_or_band"),
    ("Channel", "channel"),
    ("Receive rate", "receive_rate"),
    ("Transmit rate", "transmit_rate"),
)


class ConnectionDiagnosticsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.default_interface = settings_service.load_settings()["default_interface"]
        layout = QVBoxLayout(self)

        title = QLabel("Connection Diagnostics")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Check the health of your current connection.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        note = QLabel(
            "Uses local OS tools. Running diagnostics pings the selected interface's "
            "default gateway and looks up example.com using configured DNS; no scan "
            "history or network inventory is sent.")
        note.setWordWrap(True)
        layout.addWidget(note)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Interface:"))
        self.interface_box = QComboBox()
        controls.addWidget(self.interface_box)
        self.refresh_button = QPushButton("Refresh interfaces")
        self.refresh_button.clicked.connect(self.refresh_interfaces)
        controls.addWidget(self.refresh_button)
        controls.addStretch()
        layout.addLayout(controls)

        actions = QHBoxLayout()
        self.run_button = QPushButton("Run diagnostics")
        self.run_button.clicked.connect(self.start_diagnostics)
        actions.addStretch()
        actions.addWidget(self.run_button)
        layout.addLayout(actions)

        self.status_label = QLabel("Run diagnostics to check this connection.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.results = QTableWidget(0, 2)
        self.results.setHorizontalHeaderLabels(["Check", "Result"])
        self.results.setEditTriggers(QTableWidget.NoEditTriggers)
        self.results.setSelectionBehavior(QTableWidget.SelectRows)
        self.results.setAlternatingRowColors(True)
        layout.addWidget(self.results)
        layout.addStretch()

        self.refresh_interfaces()

    def refresh_interfaces(self):
        selected = self.interface_box.currentText()
        self.interface_box.clear()
        interfaces = scanner.get_wifi_interfaces()
        for interface in interfaces:
            self.interface_box.addItem(interface)
        preferred = (
            selected if selected in interfaces
            else self.default_interface if self.default_interface in interfaces
            else ""
        )
        if preferred:
            self.interface_box.setCurrentText(preferred)

    def set_default_interface(self, interface):
        self.default_interface = interface
        if interface and self.interface_box.findText(interface) >= 0:
            self.interface_box.setCurrentText(interface)
        elif not interface and self.interface_box.count():
            self.interface_box.setCurrentIndex(0)

    def start_diagnostics(self):
        if self.worker and self.worker.isRunning():
            return
        interface = self.interface_box.currentText()
        if not interface:
            QMessageBox.information(
                self, "No Wi-Fi interface", "No Wi-Fi interface is available.")
            return

        self.run_button.setEnabled(False)
        self.run_button.setText("Checking...")
        self.status_label.setText("Collecting local connection diagnostics...")
        self.worker = DiagnosticsWorker(interface)
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def show_results(self, result):
        wireless = result["wireless"]
        rows = [("Selected interface", result["interface"])]
        for label, key in DETAILS:
            value = (
                wireless.get("radio") or wireless.get("band", "")
                if key == "radio_or_band"
                else wireless.get(key, "")
            )
            rows.append((label, value or "Not reported"))
        rows.extend([
            ("Default gateway", result["gateway"]),
            ("Gateway ping", result["gateway_check"]),
            ("DNS servers", ", ".join(result["dns_servers"]) or "Not reported"),
            ("DNS lookup (example.com)", result["dns_check"]),
        ])

        self.results.setRowCount(len(rows))
        for row, (label, value) in enumerate(rows):
            self.results.setItem(row, 0, QTableWidgetItem(str(label)))
            self.results.setItem(row, 1, QTableWidgetItem(str(value)))
        self.results.resizeColumnsToContents()

        issues = result["issues"]
        self.status_label.setText(
            "Some checks were unavailable: " + "; ".join(issues)
            if issues
            else "Diagnostics complete."
        )

    def on_error(self, details):
        QMessageBox.critical(self, "Diagnostics failed", details)
        self.status_label.setText("Diagnostics failed.")

    def on_done(self):
        self.run_button.setEnabled(True)
        self.run_button.setText("Run diagnostics")
