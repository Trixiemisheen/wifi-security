"""Standalone read-only Wi-Fi adapter capability inspector."""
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
from wifisec.ui.workers import AdapterCapabilitiesWorker

CAPABILITY_ROWS = (
    ("interface", "Interface"),
    ("driver", "Driver"),
    ("vendor", "Vendor"),
    ("provider", "Provider"),
    ("driver_date", "Driver date"),
    ("driver_version", "Driver version"),
    ("standards", "Wi-Fi standards"),
    ("bands", "Supported bands"),
    ("security", "Reported security modes"),
    ("interface_modes", "Interface modes"),
)


class AdapterCapabilitiesPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.default_interface = settings_service.load_settings()["default_interface"]
        layout = QVBoxLayout(self)

        title = QLabel("Adapter Capabilities")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("What your Wi-Fi adapter reports it can do.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
        note = QLabel(
            "Reads capabilities reported by the selected Wi-Fi adapter and OS. "
            "This is read-only; fields the driver or platform does not expose are "
            "shown as not reported rather than inferred."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Wi-Fi interface:"))
        self.interface_box = QComboBox()
        controls.addWidget(self.interface_box)
        self.refresh_button = QPushButton("Refresh interfaces")
        self.refresh_button.clicked.connect(self.refresh_interfaces)
        controls.addWidget(self.refresh_button)
        controls.addStretch()
        layout.addLayout(controls)

        actions = QHBoxLayout()
        self.inspect_button = QPushButton("Inspect adapter")
        self.inspect_button.clicked.connect(self.inspect_adapter)
        actions.addStretch()
        actions.addWidget(self.inspect_button)
        layout.addLayout(actions)

        self.status_label = QLabel("Select an adapter to inspect its reported capabilities.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.table = QTableWidget(len(CAPABILITY_ROWS), 2)
        self.table.setHorizontalHeaderLabels(["Capability", "Reported value"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        for row, (_key, label) in enumerate(CAPABILITY_ROWS):
            self.table.setItem(row, 0, QTableWidgetItem(label))
            self.table.setItem(row, 1, QTableWidgetItem("Not reported"))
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

    def inspect_adapter(self):
        if self.worker and self.worker.isRunning():
            return
        interface = self.interface_box.currentText()
        if not interface:
            QMessageBox.information(
                self, "No Wi-Fi interface", "Select an available Wi-Fi interface.")
            return
        self.inspect_button.setEnabled(False)
        self.inspect_button.setText("Inspecting...")
        self.status_label.setText("Reading adapter capabilities...")
        self.worker = AdapterCapabilitiesWorker(interface)
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def show_results(self, details):
        for row, (key, _label) in enumerate(CAPABILITY_ROWS):
            value = details.get(key)
            if isinstance(value, (list, tuple)):
                value = ", ".join(str(item) for item in value)
            self.table.setItem(
                row,
                1,
                QTableWidgetItem(str(value) if value else "Not reported"),
            )
        self.table.resizeColumnsToContents()
        self.status_label.setText(
            f"Displayed capabilities reported for {details.get('interface') or 'adapter'}."
        )

    def on_error(self, details):
        self.status_label.setText("Could not read adapter capabilities.")
        QMessageBox.warning(self, "Adapter inspection failed", details)

    def on_done(self):
        self.inspect_button.setEnabled(True)
        self.inspect_button.setText("Inspect adapter")
