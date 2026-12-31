"""Scan page: interface picker, scan button, results table, exports."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core import scanner
from wifisec.services import scan_history
from wifisec.services import settings as settings_service
from wifisec.ui.presentation import security_colour, signal_bars
from wifisec.ui.workers import ScanWorker

COLUMNS = ["ESSID", "BSSID", "Ch", "Encryption", "Signal", "Quality",
           "Security", "WPS"]


class ScannerPage(QWidget):
    journal_updated = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.default_interface = settings_service.load_settings()["default_interface"]
        layout = QVBoxLayout(self)

        title = QLabel("Scanner")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Nearby access points, their security, and signal strength.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        top = QHBoxLayout()
        top.addWidget(QLabel("Interface:"))
        self.iface_box = QComboBox()
        top.addWidget(self.iface_box)
        self.refresh_btn = QPushButton("Refresh interfaces")
        self.refresh_btn.clicked.connect(self.refresh_interfaces)
        top.addWidget(self.refresh_btn)
        top.addStretch()
        layout.addLayout(top)

        scan_actions = QHBoxLayout()
        scan_actions.addStretch()
        self.scan_btn = QPushButton("Scan")
        self.scan_btn.clicked.connect(self.start_scan)
        scan_actions.addWidget(self.scan_btn)
        layout.addLayout(scan_actions)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        header.setSectionResizeMode(6, QHeaderView.Stretch)
        self.table.setToolTip(
            "WPS Unknown means the operating system scan did not expose "
            "WPS state; it is never guessed.")
        layout.addWidget(self.table)
        self.status_label = QLabel("")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.empty_label = QLabel(
            "No scan yet. Choose an interface and press Scan to see nearby networks.")
        self.empty_label.setObjectName("empty_state")
        layout.addWidget(self.empty_label)

        bottom = QHBoxLayout()
        csv_btn = QPushButton("Export CSV")
        csv_btn.clicked.connect(lambda: self.export("csv"))
        json_btn = QPushButton("Export JSON")
        json_btn.clicked.connect(lambda: self.export("json"))
        bottom.addWidget(csv_btn)
        bottom.addWidget(json_btn)
        bottom.addStretch()
        layout.addLayout(bottom)

        report_actions = QHBoxLayout()
        txt_btn = QPushButton("Export TXT report")
        txt_btn.clicked.connect(self.export_txt)
        report_actions.addWidget(txt_btn)
        self.anonymize_report_cb = QCheckBox("Anonymize TXT report")
        anonymize_default = settings_service.load_settings().get(
            "anonymize_exports_default", True)
        self.anonymize_report_cb.setChecked(bool(anonymize_default))
        self.anonymize_report_cb.setToolTip(
            "Replace network names and BSSIDs in the TXT report before sharing.")
        report_actions.addWidget(self.anonymize_report_cb)
        report_actions.addStretch()
        layout.addLayout(report_actions)

        self.last_networks = []
        self.refresh_interfaces()

    def refresh_interfaces(self):
        selected = self.iface_box.currentText()
        self.iface_box.clear()
        interfaces = scanner.get_wifi_interfaces()
        for iface in interfaces:
            self.iface_box.addItem(iface)
        preferred = (
            selected if selected in interfaces
            else self.default_interface if self.default_interface in interfaces
            else ""
        )
        if preferred:
            self.iface_box.setCurrentText(preferred)

    def set_default_interface(self, interface):
        self.default_interface = interface
        if interface and self.iface_box.findText(interface) >= 0:
            self.iface_box.setCurrentText(interface)
        elif not interface and self.iface_box.count():
            self.iface_box.setCurrentIndex(0)

    def start_scan(self):
        current = settings_service.load_settings()
        if current.get("developer_mode") and current.get("demo_data"):
            from wifisec.core.demo_data import DEMO_NETWORKS
            from wifisec.services import devlog

            devlog.log("Demo data scan (fictional networks)")
            self.status_label.setText(
                "Demo data mode: showing fictional networks, not a real scan.")
            self.populate([dict(network) for network in DEMO_NETWORKS], record=False)
            return
        if self.worker and self.worker.isRunning():
            return
        iface = self.iface_box.currentText() or None
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning...")
        self.worker = ScanWorker(iface)
        self.worker.finished_ok.connect(self.on_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def on_results(self, networks):
        self.populate(networks, record=True)

    def populate(self, networks, record=True):
        self.last_networks = networks
        self.empty_label.setVisible(not networks)
        if not networks:
            self.empty_label.setText(
                "No networks found. Check the interface and try scanning again.")
        self.table.setRowCount(0)
        for net in networks:
            row = self.table.rowCount()
            self.table.insertRow(row)
            for col, key in enumerate(["ESSID", "BSSID", "Channel",
                                       "Encryption", "Signal", "Quality(%)",
                                       "Security Level", "WPS"]):
                value = str(net.get(key, ""))
                if col == 5:
                    value = f"{signal_bars(value)} {value}%".replace("%%", "%")
                if col == 7:
                    state = scanner.wps_state(net)
                    value = ("⚠ WPS ON" if state is True
                             else "Off" if state is False else "Unknown")
                item = QTableWidgetItem(value)
                if col in (2, 5, 6, 7):
                    item.setTextAlignment(Qt.AlignCenter)
                if col == 7 and scanner.wps_state(net) is True:
                    item.setForeground(QBrush(QColor("#d97706")))
                    font = QFont(item.font())
                    font.setBold(True)
                    item.setFont(font)
                if col in (3, 6):
                    item.setForeground(
                        QBrush(QColor(security_colour(net.get(key, "")))))
                    font = QFont(item.font())
                    font.setBold(True)
                    item.setFont(font)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        if not record:
            return
        try:
            scan_history.record_scan(networks)
        except scan_history.ScanHistoryError as error:
            QMessageBox.warning(
                self,
                "Scan journal unavailable",
                f"The scan completed, but its snapshot could not be saved:\n{error}",
            )
        else:
            self.journal_updated.emit()
        self._check_evil_twin(networks)

    def _check_evil_twin(self, networks):
        """Baseline update + likely-twin alert after a real scan."""
        from wifisec.services import evil_twin as twin_service

        try:
            _findings, alerts = twin_service.check_scan(networks)
        except OSError:
            return  # baseline unwritable: scan results still stand
        if alerts and settings_service.load_settings().get(
                "evil_twin_alerts", True):
            QMessageBox.warning(
                self, "Possible evil twin", "\n\n".join(alerts))

    def on_error(self, tb):
        QMessageBox.critical(self, "Scan failed", tb)

    def on_done(self):
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Scan")

    def export(self, kind):
        if not self.last_networks:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save results", "")
        if not path:
            return
        if kind == "csv":
            scanner.save_results_csv(self.last_networks, path)
        else:
            scanner.save_results_json(self.last_networks, path)

    def export_txt(self):
        if not self.last_networks:
            return
        report = scanner.generate_report(
            self.last_networks,
            anonymize=self.anonymize_report_cb.isChecked(),
        )
        scanner.export_report_txt(report)