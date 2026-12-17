"""Standalone read-only local device inventory."""
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.services import alerts
from wifisec.services import settings as settings_service
from wifisec.ui.presentation import GOOD, NEUTRAL
from wifisec.ui.workers import DeviceInventoryWorker


class DeviceInventoryPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        layout = QVBoxLayout(self)

        title = QLabel("Local Device Inventory")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Devices your computer has recently seen on this network.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
        note = QLabel(
            "Read from this computer's local cache only. Nothing is scanned "
            "or contacted, and entries may be stale."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        self.refresh_button = QPushButton("Read local device cache")
        self.refresh_button.clicked.connect(self.refresh_inventory)
        layout.addWidget(self.refresh_button)
        self.status_label = QLabel(
            "Read the local cache to view recently observed devices.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["IP address", "MAC address", "Vendor", "Interface", "State"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

    def refresh_inventory(self):
        if self.worker and self.worker.isRunning():
            return
        self.refresh_button.setEnabled(False)
        self.refresh_button.setText("Reading cache...")
        self.worker = DeviceInventoryWorker()
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def show_results(self, rows):
        self.table.setRowCount(len(rows))
        for row, device in enumerate(rows):
            for column, key in enumerate(
                    ("ip", "mac", "vendor", "interface", "state")):
                item = QTableWidgetItem(device.get(key, ""))
                if key == "state":
                    active = str(device.get(key, "")).casefold() in {
                        "reachable", "permanent", "delay", "probe"}
                    item.setForeground(
                        QBrush(QColor(GOOD if active else NEUTRAL)))
                self.table.setItem(row, column, item)
        self.table.resizeColumnsToContents()
        self.status_label.setText(
            f"Found {len(rows)} usable neighbor-cache entr"
            f"{'y' if len(rows) == 1 else 'ies'}."
        )
        if settings_service.load_settings().get("new_device_alerts", True):
            new_devices = alerts.check_new_devices(rows)
            if new_devices:
                names = ", ".join(
                    f"{d.get('mac', '?')} ({d.get('vendor') or 'unknown vendor'})"
                    for d in new_devices[:5])
                QMessageBox.warning(
                    self,
                    "New device on this network",
                    f"{len(new_devices)} device(s) not seen before: {names}. "
                    "If you do not recognise them, check your router's "
                    "connected-devices list and consider changing the "
                    "Wi-Fi password.",
                )

    def on_error(self, details):
        self.status_label.setText("Could not read local device cache.")
        QMessageBox.warning(self, "Device inventory unavailable", details)

    def on_done(self):
        self.refresh_button.setEnabled(True)
        self.refresh_button.setText("Read local device cache")
