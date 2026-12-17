"""Password viewer page."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.password_auditor import export_to_csv
from wifisec.core.wifi_qr import wifi_qr_png
from wifisec.services import settings as settings_service
from wifisec.services.admin_check import privilege_warning
from wifisec.ui.workers import PasswordWorker

COLUMNS = ["#", "SSID", "Password"]


class PasswordPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        layout = QVBoxLayout(self)

        title = QLabel("Password Viewer")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Saved networks on this computer, and QR codes for guests.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        self.warning = QLabel(privilege_warning())
        self.warning.setObjectName("banner")
        self.warning.setWordWrap(True)
        self.warning.setVisible(bool(privilege_warning()))
        layout.addWidget(self.warning)

        top = QHBoxLayout()
        self.load_btn = QPushButton("Load profiles")
        self.load_btn.clicked.connect(lambda: self.load(reveal=False))
        self.reveal_btn = QPushButton("Load with passwords")
        self.reveal_btn.clicked.connect(lambda: self.load(reveal=True))
        self.export_btn = QPushButton("Export CSV")
        self.export_btn.clicked.connect(self.export)
        self.qr_btn = QPushButton("Show guest QR code")
        self.qr_btn.clicked.connect(self.show_qr)
        top.addWidget(self.load_btn)
        top.addWidget(self.reveal_btn)
        top.addWidget(self.export_btn)
        top.addWidget(self.qr_btn)
        top.addStretch()
        layout.addLayout(top)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        layout.addWidget(self.table)
        self.empty_label = QLabel(
            "No profiles loaded yet. Press 'Load profiles' to list saved "
            "networks, or 'Load with passwords' to reveal them.")
        self.empty_label.setObjectName("empty_state")
        self.empty_label.setWordWrap(True)
        layout.addWidget(self.empty_label)

        self.profiles = []

    def load(self, reveal=False):
        if reveal and settings_service.load_settings().get(
                "confirm_password_reveal", True):
            answer = QMessageBox.question(
                self,
                "Reveal saved passwords?",
                "Saved Wi-Fi passwords will be shown on screen. Make sure "
                "nobody is watching, and clear them when you are done.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return
        if self.worker and self.worker.isRunning():
            return
        self.load_btn.setEnabled(False)
        self.reveal_btn.setEnabled(False)
        self.worker = PasswordWorker(reveal=reveal)
        self.worker.finished_ok.connect(self.on_results)
        self.worker.failed.connect(
            lambda tb: QMessageBox.critical(self, "Error", tb))
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def on_results(self, profiles):
        self.profiles = profiles
        self.empty_label.setVisible(not profiles)
        if not profiles:
            self.empty_label.setText(
                "No saved Wi-Fi profiles were found on this computer.")
        self.table.setRowCount(0)
        for p in profiles:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(str(p["index"])))
            self.table.setItem(row, 1, QTableWidgetItem(p["name"]))
            self.table.setItem(row, 2, QTableWidgetItem(p.get("password", "***")))

    def on_done(self):
        self.load_btn.setEnabled(True)
        self.reveal_btn.setEnabled(True)

    def export(self):
        if not self.profiles:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save CSV", "wifi_profiles.csv")
        if path:
            export_to_csv(self.profiles, path)


    def show_qr(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.profiles):
            QMessageBox.information(
                self, "Guest QR code",
                "Load profiles, then select a network first.")
            return
        profile = self.profiles[row]
        password = profile.get("password")
        if not password or password == "***":
            QMessageBox.information(
                self, "Guest QR code",
                "Use 'Load with passwords' first so the QR code can "
                "include the network password.")
            return
        try:
            png = wifi_qr_png(profile["name"], password)
        except Exception as error:  # QR generation should not crash the page
            QMessageBox.warning(self, "Guest QR code", str(error))
            return

        dialog = QDialog(self)
        dialog.setWindowTitle(f"Guest QR code - {profile['name']}")
        layout = QVBoxLayout(dialog)
        note = QLabel(
            f"Guests can scan this code to join '{profile['name']}'. "
            "Treat it like the password itself.")
        note.setWordWrap(True)
        layout.addWidget(note)
        image = QLabel()
        pixmap = QPixmap()
        pixmap.loadFromData(png, "PNG")
        image.setPixmap(pixmap)
        image.setAlignment(Qt.AlignCenter)
        layout.addWidget(image)
        save_btn = QPushButton("Save QR code as PNG")
        save_btn.clicked.connect(lambda: self._save_qr(dialog, profile, png))
        layout.addWidget(save_btn)
        dialog.exec()

    def _save_qr(self, dialog, profile, png):
        safe_name = "".join(
            char if char.isalnum() or char in "-_" else "_"
            for char in profile["name"]
        ) or "wifi"
        path, _ = QFileDialog.getSaveFileName(
            dialog, "Save QR code", f"{safe_name}-qr.png", "PNG images (*.png)")
        if path:
            with open(path, "wb") as qr_file:
                qr_file.write(png)
