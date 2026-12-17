"""Standalone live read-only signal monitor for the current Wi-Fi link."""
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core import scanner
from wifisec.services import settings as settings_service
from wifisec.ui.workers import SignalMonitorWorker


class SignalMonitorPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.default_interface = settings_service.load_settings()["default_interface"]
        layout = QVBoxLayout(self)

        title = QLabel("Live Signal Monitor")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Watch signal strength change over time.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
        note = QLabel(
            "Samples signal strength for the current connection on one Wi-Fi "
            "interface. This is read-only and does not scan nearby networks. "
            "Signal and connection details are not saved to the scan journal."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Interface:"))
        self.interface_box = QComboBox()
        controls.addWidget(self.interface_box, 1)
        self.refresh_button = QPushButton("Refresh interfaces")
        self.refresh_button.clicked.connect(self.refresh_interfaces)
        controls.addWidget(self.refresh_button)
        controls.addStretch()
        layout.addLayout(controls)

        sample_controls = QHBoxLayout()
        self.duration_box = QSpinBox()
        self.duration_box.setRange(1, 300)
        self.duration_box.setValue(30)
        self.duration_box.setSuffix(" sec")
        sample_controls.addWidget(QLabel("Duration:"))
        sample_controls.addWidget(self.duration_box)
        sample_controls.addWidget(QLabel("Interval:"))
        self.interval_box = QSpinBox()
        self.interval_box.setRange(1, 10)
        self.interval_box.setValue(2)
        self.interval_box.setSuffix(" sec")
        sample_controls.addWidget(self.interval_box)
        sample_controls.addStretch()
        layout.addLayout(sample_controls)

        buttons = QHBoxLayout()
        self.start_button = QPushButton("Start monitoring")
        self.start_button.clicked.connect(self.start_monitoring)
        buttons.addWidget(self.start_button)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_monitoring)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self.status_label = QLabel("Choose an interface and start monitoring.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Elapsed", "Signal", "Connection"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)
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

    def start_monitoring(self):
        if self.worker and self.worker.isRunning():
            return
        interface = self.interface_box.currentText()
        if not interface:
            QMessageBox.information(
                self, "No Wi-Fi interface", "Select an available Wi-Fi interface.")
            return
        self.table.setRowCount(0)
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.status_label.setText("Monitoring current-link signal...")
        self.worker = SignalMonitorWorker(
            interface,
            self.duration_box.value(),
            self.interval_box.value(),
        )
        self.worker.sample.connect(self.add_sample)
        self.worker.finished_ok.connect(self.on_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def add_sample(self, sample):
        row = self.table.rowCount()
        self.table.insertRow(row)
        values = (
            f"{sample['elapsed_seconds']:.1f} sec",
            sample["signal"],
            sample["connection"],
        )
        for column, value in enumerate(values):
            self.table.setItem(row, column, QTableWidgetItem(value))
        self.table.scrollToBottom()

    def on_results(self, samples):
        if samples:
            message = (
                "Monitoring stopped"
                if self.worker and self.worker.cancelled
                else "Monitoring complete"
            )
            self.status_label.setText(f"{message}; collected {len(samples)} signal sample(s).")
        else:
            self.status_label.setText("Monitoring stopped before a sample was collected.")

    def on_error(self, details):
        self.status_label.setText("Signal monitoring failed.")
        QMessageBox.warning(self, "Signal monitoring failed", details)

    def on_done(self):
        self.start_button.setEnabled(True)
        self.cancel_button.setEnabled(False)

    def cancel_monitoring(self):
        if self.worker:
            self.worker.cancel()
            self.status_label.setText("Cancellation requested...")
