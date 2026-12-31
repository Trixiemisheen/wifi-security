"""Local scan journal and comparison with the previous scan."""
from PySide6.QtCore import Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from wifisec.services import scan_history, scan_reminder
from wifisec.services import settings as settings_service
from wifisec.services.security_passport import build_security_passport
from wifisec.ui.presentation import event_colour


class ScanJournalPage(QWidget):
    history_cleared = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        title = QLabel("Scan Journal")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("How nearby networks change between scans, stored only on this device.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        note = QLabel(
            "Changes are clues to review, not proof of an attack. A new mesh "
            "node shows as a watch item; a likely evil twin is flagged in "
            "red with its reasons. A twin copying the real access point "
            "exactly cannot be told apart without monitor-mode hardware.")
        note.setToolTip(
            "Snapshots stay on this device and include network names and "
            "BSSIDs. Matching uses BSSID; address randomisation, signal "
            "range, and scan conditions can make networks appear new or "
            "not seen.")
        note.setWordWrap(True)
        layout.addWidget(note)

        controls = QGridLayout()
        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self.refresh)
        clear_button = QPushButton("Clear journal")
        clear_button.clicked.connect(self.clear)
        reminder_button = QPushButton("Set scan reminder")
        reminder_button.clicked.connect(self.set_scan_reminder)
        clear_reminder_button = QPushButton("Clear reminder")
        clear_reminder_button.clicked.connect(self.clear_scan_reminder)
        passport_button = QPushButton("Export Security Passport")
        passport_button.clicked.connect(self.export_passport)
        self.anonymize_passport_cb = QCheckBox("Anonymize report")
        anonymize_default = settings_service.load_settings().get(
            "anonymize_exports_default", True)
        self.anonymize_passport_cb.setChecked(bool(anonymize_default))
        self.anonymize_passport_cb.setToolTip(
            "Replace network names and BSSIDs in the passport.")
        for index, widget in enumerate((
            refresh_button,
            clear_button,
            reminder_button,
            clear_reminder_button,
            passport_button,
            self.anonymize_passport_cb,
        )):
            controls.addWidget(widget, index // 3, index % 3)
        controls.setColumnStretch(2, 1)
        layout.addLayout(controls)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.reminder_label = QLabel()
        self.reminder_label.setWordWrap(True)
        layout.addWidget(self.reminder_label)

        layout.addWidget(QLabel("Changes since the previous scan"))
        self.changes_table = QTableWidget(0, 4)
        self.changes_table.setHorizontalHeaderLabels(
            ["Change", "Network", "BSSID", "Details"])
        self.changes_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.changes_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.changes_table.setAlternatingRowColors(True)
        self.changes_table.setWordWrap(True)
        self.changes_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.Stretch)
        layout.addWidget(self.changes_table, 2)

        self.history_tabs = QTabWidget()
        self.history_table = QTableWidget(0, 2)
        self.history_table.setHorizontalHeaderLabels(["Scanned at", "Networks"])
        self.history_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.history_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.history_table.setAlternatingRowColors(True)
        self.history_tabs.addTab(self.history_table, "Recent snapshots")

        self.signal_table = QTableWidget(0, 3)
        self.signal_table.setHorizontalHeaderLabels(
            ["Network", "BSSID", "Signal (last 12 scans)"])
        self.signal_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.signal_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.signal_table.setAlternatingRowColors(True)
        self.history_tabs.addTab(self.signal_table, "Signal history")
        self.history_tabs.setMinimumHeight(180)
        layout.addWidget(self.history_tabs, 1)

        self.refresh()

    def refresh(self):
        self.refresh_scan_reminder()
        try:
            history = scan_history.load_history()
        except scan_history.ScanHistoryError as error:
            self.status_label.setText(str(error))
            self.changes_table.setRowCount(0)
            self.history_table.setRowCount(0)
            self.signal_table.setRowCount(0)
            return

        self.history_table.setRowCount(0)
        for snapshot in reversed(history[-50:]):
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            values = (
                snapshot["timestamp"],
                str(len(snapshot["networks"])),
            )
            for column, value in enumerate(values):
                self.history_table.setItem(row, column, QTableWidgetItem(value))
        self.history_table.resizeColumnsToContents()

        self.signal_table.setRowCount(0)
        for entry in scan_history.signal_history(history):
            network = entry["network"]
            qualities = entry["qualities"]
            sparkline = _signal_sparkline(qualities)
            row = self.signal_table.rowCount()
            self.signal_table.insertRow(row)
            values = (
                str(network.get("ESSID") or "<hidden>"),
                str(network.get("BSSID") or ""),
                sparkline,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                self.signal_table.setItem(row, column, item)
            self.signal_table.item(row, 2).setToolTip(
                "Oldest to newest: "
                + ", ".join(
                    f"{quality}%" if quality is not None else "not seen"
                    for quality in qualities
                )
            )
        self.signal_table.resizeColumnsToContents()

        self.changes_table.setRowCount(0)
        if not history:
            self.status_label.setText(
                "No saved scans yet. Run a scan to create the first baseline.")
            return

        latest = history[-1]
        if len(history) == 1:
            self.status_label.setText(
                f"Baseline saved at {latest['timestamp']} with "
                f"{len(latest['networks'])} network(s). Run another scan to compare.")
            return

        comparison = scan_history.compare_snapshots(history[-2], latest)
        if comparison["inconclusive"]:
            self.status_label.setText(
                f"Latest scan at {latest['timestamp']} found "
                f"{len(latest['networks'])} network(s). Comparison is inconclusive "
                "because one of the scans found no networks.")
            return

        events = comparison["events"]
        if events:
            summary = f"{len(events)} change(s) detected."
        else:
            summary = "No BSSID-matched changes detected."
        if comparison["untracked"]:
            summary += (
                f" {comparison['untracked']} network observation(s) without a "
                "BSSID were excluded from matching."
            )
        self.status_label.setText(
            f"Compared the latest scan at {latest['timestamp']} with the previous "
            f"snapshot. {summary}")

        labels = {
            "new": "First seen",
            "not_seen": "Not seen",
            "security_downgrade": "Possible security downgrade",
            "security_change": "Security mode changed",
            "channel_change": "Channel changed",
            "possible_rogue_ap": "Likely evil twin",
            "evil_twin_watch": "New AP for known network (watch)",
        }
        for event in events:
            network = event["network"]
            row = self.changes_table.rowCount()
            self.changes_table.insertRow(row)
            values = (
                labels[event["kind"]],
                str(network.get("ESSID") or "<hidden>"),
                str(network.get("BSSID") or ""),
                event["details"],
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setForeground(
                        QBrush(QColor(event_colour(event["kind"]))))
                    font = QFont(item.font())
                    font.setBold(True)
                    item.setFont(font)
                self.changes_table.setItem(row, column, item)
        self.changes_table.resizeColumnsToContents()
        self.changes_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.Stretch)
        self.changes_table.resizeRowsToContents()

    def refresh_scan_reminder(self):
        try:
            scheduled = scan_reminder.scheduled()
        except scan_reminder.ScanReminderError as error:
            self.reminder_label.setText(f"Invalid saved reminder: {error}")
            return
        if scheduled is None:
            self.reminder_label.setText("No scan reminder set.")
        elif scan_reminder.is_due(scheduled):
            self.reminder_label.setText(
                f"Scan reminder is due: {scheduled.isoformat(timespec='minutes')}")
        else:
            self.reminder_label.setText(
                f"Next scan reminder: {scheduled.isoformat(timespec='minutes')}")

    def set_scan_reminder(self):
        days, accepted = QInputDialog.getInt(
            self,
            "Set scan reminder",
            "Remind me after how many days?",
            7,
            1,
            365,
        )
        if not accepted:
            return
        try:
            scan_reminder.schedule(days)
        except OSError as error:
            QMessageBox.critical(
                self, "Could not save reminder", f"The reminder was not saved:\n{error}")
            return
        self.refresh_scan_reminder()

    def clear_scan_reminder(self):
        try:
            scan_reminder.clear()
        except OSError as error:
            QMessageBox.critical(
                self, "Could not clear reminder", f"The reminder remains set:\n{error}")
            return
        self.refresh_scan_reminder()

    def clear(self):
        answer = QMessageBox.question(
            self,
            "Clear scan journal",
            "Delete all locally saved scan snapshots? This cannot be undone.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            scan_history.clear_history()
        except scan_history.ScanHistoryError as error:
            QMessageBox.critical(self, "Could not clear journal", str(error))
            return
        self.refresh()
        self.history_cleared.emit()

    def export_passport(self):
        try:
            history = scan_history.load_history()
        except scan_history.ScanHistoryError as error:
            QMessageBox.critical(self, "Could not create passport", str(error))
            return
        if not history:
            QMessageBox.information(
                self, "No scan history", "Run a scan before creating a passport.")
            return

        report = build_security_passport(
            history,
            anonymize=self.anonymize_passport_cb.isChecked(),
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Security Passport",
            "wifi_security_passport.txt",
            "Text files (*.txt)",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as report_file:
                report_file.write(report)
        except OSError as error:
            QMessageBox.critical(
                self,
                "Could not save passport",
                f"The passport could not be saved:\n{error}",
            )
            return
        QMessageBox.information(
            self, "Passport saved", f"Security Passport saved to:\n{path}")


def _signal_sparkline(qualities):
    levels = "▁▂▃▄▅▆▇█"
    return "".join(
        "-" if quality is None else levels[round(quality * (len(levels) - 1) / 100)]
        for quality in qualities
    )
