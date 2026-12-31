"""Password viewer page with the Password Strength Auditor."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QFont, QGuiApplication, QPixmap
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

from wifisec.core.password_auditor import (
    audit_profiles,
    export_audit_csv,
    export_to_csv,
    generate_passphrase,
)
from wifisec.core.wifi_qr import wifi_qr_png
from wifisec.services import settings as settings_service
from wifisec.services.admin_check import privilege_warning
from wifisec.services.fix_it_guide import build_password_fix_it_guide
from wifisec.ui.presentation import BAD, GOOD, NEUTRAL, WARN
from wifisec.ui.workers import PasswordWorker

COLUMNS = ["#", "SSID", "Password", "Strength", "Crack time"]
GRADE_COLOURS = {0: BAD, 1: BAD, 2: WARN, 3: GOOD, 4: GOOD}


class PasswordPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        layout = QVBoxLayout(self)

        title = QLabel("Password Viewer")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel(
            "Saved networks on this computer, QR codes for guests, and a "
            "strength audit of your own saved passwords. Auditing grades "
            "passwords locally; they are never logged or sent anywhere.")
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
        self.audit_btn = QPushButton("Audit strength")
        self.audit_btn.setToolTip(
            "Grade saved passwords without showing them on screen")
        self.audit_btn.clicked.connect(lambda: self.load(reveal=True, audit=True))
        self.export_audit_btn = QPushButton("Export audit (no passwords)")
        self.export_audit_btn.clicked.connect(self.export_audit)
        self.export_btn = QPushButton("Export CSV")
        self.export_btn.clicked.connect(self.export)
        self.qr_btn = QPushButton("Show guest QR code")
        self.qr_btn.clicked.connect(self.show_qr)
        top.addWidget(self.load_btn)
        top.addWidget(self.reveal_btn)
        top.addWidget(self.audit_btn)
        top.addStretch()
        layout.addLayout(top)
        second = QHBoxLayout()
        second.addWidget(self.export_audit_btn)
        second.addWidget(self.export_btn)
        second.addWidget(self.qr_btn)
        second.addStretch()
        layout.addLayout(second)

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
        self.table.itemSelectionChanged.connect(self.show_detail)

        self.detail_label = QLabel(
            "Audit strength, then select a network to see why it got its "
            "grade and how to fix it.")
        self.detail_label.setObjectName("empty_state")
        self.detail_label.setWordWrap(True)
        layout.addWidget(self.detail_label)

        phrase_row = QHBoxLayout()
        self.passphrase_label = QLabel("")
        self.passphrase_label.setTextInteractionFlags(
            Qt.TextSelectableByMouse)
        self.passphrase_btn = QPushButton("Generate strong passphrase")
        self.passphrase_btn.clicked.connect(self.new_passphrase)
        self.copy_phrase_btn = QPushButton("Copy passphrase")
        self.copy_phrase_btn.clicked.connect(self.copy_passphrase)
        phrase_row.addWidget(self.passphrase_btn)
        phrase_row.addWidget(self.passphrase_label)
        phrase_row.addWidget(self.copy_phrase_btn)
        phrase_row.addStretch()
        layout.addLayout(phrase_row)

        self.profiles = []
        self.audit = []
        self.audit_mode = False

    def load(self, reveal=False, audit=False):
        current = settings_service.load_settings()
        if current.get("developer_mode") and current.get("demo_data"):
            from wifisec.core.demo_data import DEMO_PROFILES
            from wifisec.services import devlog

            devlog.log("Demo data password audit (fictional profiles)")
            self.audit_mode = True
            self.on_results([dict(p) for p in DEMO_PROFILES])
            self.detail_label.setText(
                "Demo data mode: fictional profiles with fake passwords, "
                "not your real saved networks. Select one for detail.")
            return
        if reveal and current.get("confirm_password_reveal", True):
            answer = QMessageBox.question(
                self,
                "Audit saved passwords?" if audit else
                "Reveal saved passwords?",
                "Saved Wi-Fi passwords will be read and graded locally. "
                "They stay masked on screen and are never logged or sent "
                "anywhere." if audit else
                "Saved Wi-Fi passwords will be shown on screen. Make sure "
                "nobody is watching, and clear them when you are done.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return
        if self.worker and self.worker.isRunning():
            return
        self.audit_mode = audit
        self.load_btn.setEnabled(False)
        self.reveal_btn.setEnabled(False)
        self.audit_btn.setEnabled(False)
        self.worker = PasswordWorker(reveal=reveal)
        self.worker.finished_ok.connect(self.on_results)
        self.worker.failed.connect(
            lambda tb: QMessageBox.critical(self, "Error", tb))
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def on_results(self, profiles):
        self.profiles = profiles
        # Grade only when passwords were actually loaded; audit results
        # never carry the password itself.
        self.audit = audit_profiles(profiles) if any(
            "password" in p for p in profiles) else []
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
            shown = "***" if self.audit_mode else p.get("password", "***")
            self.table.setItem(row, 2, QTableWidgetItem(shown))
            entry = self.audit[row] if row < len(self.audit) else None
            if entry:
                chip = QTableWidgetItem(
                    f"{entry['label']} ({entry['score']}/4)")
                chip.setForeground(QBrush(QColor(
                    GRADE_COLOURS.get(entry["score"], NEUTRAL))))
                font = QFont()
                font.setBold(True)
                chip.setFont(font)
                if entry["reused_with"]:
                    chip.setToolTip(
                        "Same password also used on: "
                        + ", ".join(entry["reused_with"]))
                self.table.setItem(row, 3, chip)
                self.table.setItem(
                    row, 4, QTableWidgetItem(entry["crack_time"]))
            else:
                self.table.setItem(row, 3, QTableWidgetItem("-"))
                self.table.setItem(row, 4, QTableWidgetItem("-"))

    def on_done(self):
        self.load_btn.setEnabled(True)
        self.reveal_btn.setEnabled(True)
        self.audit_btn.setEnabled(True)

    def show_detail(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.audit):
            return
        entry = self.audit[row]
        guide = build_password_fix_it_guide(score=entry["score"])
        lines = [
            f"{entry['name']}: {entry['label']} ({entry['score']}/4), "
            f"estimated crack time {entry['crack_time']}.",
        ]
        if entry["weaknesses"]:
            lines.append("Why: " + "; ".join(entry["weaknesses"]) + ".")
        if entry["reused_with"]:
            lines.append(
                "Reused on: " + ", ".join(entry["reused_with"]) + ".")
        lines.append(f"{guide['priority']}. {guide['summary']}")
        lines.extend(
            f"{i}. {step}" for i, step in enumerate(guide["steps"], 1))
        self.detail_label.setText("\n".join(lines))

    def new_passphrase(self):
        self.passphrase_label.setText(generate_passphrase())

    def copy_passphrase(self):
        if self.passphrase_label.text():
            QGuiApplication.clipboard().setText(self.passphrase_label.text())

    def export_audit(self):
        if not self.audit:
            QMessageBox.information(
                self, "Export audit",
                "Run 'Audit strength' first, then export the grades.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save audit CSV", "password_audit.csv")
        if path:
            anonymize = settings_service.load_settings().get(
                "anonymize_exports_default", True)
            export_audit_csv(self.audit, path, anonymize=bool(anonymize))

    def export(self):
        if self.audit_mode:
            QMessageBox.information(
                self, "Export CSV",
                "Audit mode keeps passwords masked. Use 'Export audit' "
                "for grades without passwords, or 'Load with passwords' "
                "if you really want the password CSV.")
            return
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
        password = None if self.audit_mode else profile.get("password")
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
