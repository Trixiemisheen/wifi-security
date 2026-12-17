"""Standalone passive channel congestion analyzer."""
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
from wifisec.ui.workers import ChannelAnalysisWorker


class ChannelAnalysisPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.default_interface = settings_service.load_settings()["default_interface"]
        layout = QVBoxLayout(self)

        title = QLabel("Channel Congestion")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("See which channels are crowded and where there is room.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
        note = QLabel(
            "Passively scans nearby access points and compares observed channel "
            "occupancy. It does not probe devices or change router settings."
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
        self.analyze_button = QPushButton("Scan and analyze")
        self.analyze_button.clicked.connect(self.start_analysis)
        actions.addStretch()
        actions.addWidget(self.analyze_button)
        layout.addLayout(actions)

        self.status_label = QLabel("Run an analysis to compare observed channels.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(
            ["Band", "Channel", "Observed networks", "2.4 GHz nearby-channel count"]
        )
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

    def start_analysis(self):
        if self.worker and self.worker.isRunning():
            return
        interface = self.interface_box.currentText() or None
        if not scanner.IS_WINDOWS and not interface:
            QMessageBox.information(
                self, "No Wi-Fi interface", "Select an available Wi-Fi interface.")
            return
        self.analyze_button.setEnabled(False)
        self.analyze_button.setText("Scanning...")
        self.worker = ChannelAnalysisWorker(interface)
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def show_results(self, result):
        self.table.setRowCount(0)
        recommendations = []
        for band in result["bands"]:
            recommendations.append(f"{band['band']}: {band['recommendation']}")
            for channel in band["channels"]:
                row = self.table.rowCount()
                self.table.insertRow(row)
                values = (
                    band["band"],
                    str(channel["channel"]),
                    str(channel["networks"]),
                    (
                        str(channel["overlap_score"])
                        if channel["overlap_score"] is not None
                        else "Not estimated"
                    ),
                )
                for column, value in enumerate(values):
                    self.table.setItem(row, column, QTableWidgetItem(value))
        self.table.resizeColumnsToContents()
        message = (
            f"Analyzed {result['network_count']} observed network(s). "
            + " ".join(recommendations)
            if result["bands"]
            else "No usable channel data was reported."
        )
        self.status_label.setText(f"{message} {result['note']}")

    def on_error(self, details):
        QMessageBox.critical(self, "Channel analysis failed", details)
        self.status_label.setText("Channel analysis failed.")

    def on_done(self):
        self.analyze_button.setEnabled(True)
        self.analyze_button.setText("Scan and analyze")
