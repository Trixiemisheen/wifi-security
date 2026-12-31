"""Settings page."""
import os
import platform
import sys
from datetime import datetime

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from wifisec.core import scanner
from wifisec.core.config import DATA_DIR, REPORTS_DIR, TOOL_VERSION
from wifisec.services import devlog, scan_history
from wifisec.services import settings as settings_service
from wifisec.services.local_backup import (
    LocalBackupError,
    inspect_backup,
    restore_backup,
    save_backup,
)
from wifisec.services.security_passport import save_clean_security_passport
from wifisec.services.support_bundle import (
    SupportBundleError,
    save_support_bundle,
)
from wifisec.ui.theme import THEME_LABELS, THEMES
from wifisec.ui.workers import UpdateWorker


class SettingsPage(QWidget):
    history_cleared = Signal()
    history_restored = Signal()
    default_interface_changed = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self._window = parent
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.NoFrame)
        content = QWidget()
        layout = QVBoxLayout(content)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        title = QLabel(f"Settings — v{TOOL_VERSION}")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Appearance, scanning, privacy, updates, and developer tools.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        # Appearance
        appearance = QGroupBox("Appearance")
        form = QFormLayout(appearance)
        self.theme_box = QComboBox()
        for key in ("system", *THEMES):
            self.theme_box.addItem(THEME_LABELS.get(key, key), key)
        form.addRow("Theme:", self.theme_box)
        self.density_box = QComboBox()
        self.density_box.addItems(["comfortable", "compact"])
        form.addRow("Density:", self.density_box)
        self.font_size_box = QSpinBox()
        self.font_size_box.setRange(11, 17)
        self.font_size_box.setSuffix(" px")
        form.addRow("Font size:", self.font_size_box)
        self.start_page_box = QComboBox()
        self.start_page_box.addItems([
            "Dashboard", "Scanner", "Scan Journal", "Local Device Inventory",
            "Password Viewer", "Settings",
        ])
        form.addRow("Start page:", self.start_page_box)
        layout.addWidget(appearance)

        # Scanning
        scanning = QGroupBox("Scanning")
        form = QFormLayout(scanning)
        self.default_interface_box = QComboBox()
        interface_row = QHBoxLayout()
        interface_row.addWidget(self.default_interface_box)
        refresh_interfaces_btn = QPushButton("Refresh")
        refresh_interfaces_btn.clicked.connect(self.refresh_interfaces)
        interface_row.addWidget(refresh_interfaces_btn)
        form.addRow("Default Wi-Fi interface:", interface_row)
        self.new_device_alerts_cb = QCheckBox(
            "Alert when a new device appears on this network")
        form.addRow(self.new_device_alerts_cb)
        self.disconnect_alerts_cb = QCheckBox(
            "Alert on repeated disconnects (possible deauthentication)")
        form.addRow(self.disconnect_alerts_cb)
        self.evil_twin_alerts_cb = QCheckBox(
            "Alert on likely evil-twin access points")
        self.evil_twin_alerts_cb.setToolTip(
            "After a scan, warn if a network using a known name looks "
            "like an impostor. The baseline is learned locally from the "
            "access point you connect to.")
        form.addRow(self.evil_twin_alerts_cb)
        layout.addWidget(scanning)

        # Privacy & safety
        privacy = QGroupBox("Privacy && safety")
        privacy_form = QFormLayout(privacy)
        self.anonymize_cb = QCheckBox(
            "Anonymise exports by default (remove network names and BSSIDs)")
        privacy_form.addRow(self.anonymize_cb)
        self.confirm_reveal_cb = QCheckBox(
            "Ask before revealing saved Wi-Fi passwords")
        privacy_form.addRow(self.confirm_reveal_cb)
        layout.addWidget(privacy)

        # Updates
        updates = QGroupBox("Updates")
        updates_layout = QVBoxLayout(updates)
        self.updates_cb = QCheckBox(
            "Download and apply updates automatically on startup")
        updates_layout.addWidget(self.updates_cb)
        update_btn = QPushButton("Check for and install updates now")
        update_btn.clicked.connect(self.check_updates)
        updates_layout.addWidget(update_btn)
        layout.addWidget(updates)

        save_btn = QPushButton("Save settings")
        save_btn.setProperty("variant", "primary")
        save_btn.clicked.connect(self.save)
        layout.addWidget(save_btn)

        # Privacy & local data (existing actions, shorter explanation)
        privacy_box = QGroupBox("Privacy && local data")
        privacy_layout = QVBoxLayout(privacy_box)
        privacy_note = QLabel(
            "Scan history and reports stay on this device; nothing is "
            "uploaded. Backups include settings and scan history, so keep "
            "them private.")
        privacy_note.setWordWrap(True)
        privacy_note.setToolTip(
            "If this project folder is synced by another service, that "
            "service may copy local files. Packaged Windows builds check "
            "GitHub Releases for verified updates; update checks do not "
            "send scan history. Backups include observed SSIDs, BSSIDs, "
            "and any custom wordlist path.")
        privacy_layout.addWidget(privacy_note)
        privacy_paths = QLabel(
            f"Local data: {DATA_DIR}\nReports: {REPORTS_DIR}\n"
            "Clearing scan history does not delete reports already exported.")
        privacy_paths.setWordWrap(True)
        privacy_layout.addWidget(privacy_paths)
        privacy_buttons = QGridLayout()
        clean_export_btn = QPushButton("Export clean report")
        clean_export_btn.setToolTip(
            "Save an anonymized Security Passport in the local reports folder.")
        clean_export_btn.clicked.connect(self.export_clean_report)
        clear_history_btn = QPushButton("Clear scan history")
        clear_history_btn.clicked.connect(self.clear_scan_history)
        support_bundle_btn = QPushButton("Export support bundle")
        support_bundle_btn.clicked.connect(self.export_support_bundle)
        privacy_buttons.addWidget(clean_export_btn, 0, 0)
        privacy_buttons.addWidget(clear_history_btn, 0, 1)
        privacy_buttons.addWidget(support_bundle_btn, 1, 0)
        privacy_buttons.setColumnStretch(1, 1)
        privacy_layout.addLayout(privacy_buttons)
        backup_buttons = QHBoxLayout()
        backup_btn = QPushButton("Back up settings & scan history")
        backup_btn.clicked.connect(self.create_local_backup)
        backup_buttons.addWidget(backup_btn)
        restore_btn = QPushButton("Restore from backup")
        restore_btn.clicked.connect(self.restore_local_backup)
        backup_buttons.addWidget(restore_btn)
        backup_buttons.addStretch()
        privacy_layout.addLayout(backup_buttons)
        layout.addWidget(privacy_box)

        # Developer mode
        developer = QGroupBox("Developer")
        developer_layout = QVBoxLayout(developer)
        self.developer_cb = QCheckBox(
            "Developer mode (diagnostics, demo data, and log viewer)")
        self.developer_cb.toggled.connect(self._developer_toggled)
        developer_layout.addWidget(self.developer_cb)
        self.developer_panel = QWidget()
        panel_layout = QVBoxLayout(self.developer_panel)
        panel_layout.setContentsMargins(0, 0, 0, 0)
        self.verbose_cb = QCheckBox("Verbose logging")
        panel_layout.addWidget(self.verbose_cb)
        self.demo_cb = QCheckBox(
            "Demo data mode (Scanner shows fictional networks)")
        panel_layout.addWidget(self.demo_cb)
        dev_buttons = QHBoxLayout()
        diagnostics_btn = QPushButton("Copy diagnostics")
        diagnostics_btn.clicked.connect(self.copy_diagnostics)
        dev_buttons.addWidget(diagnostics_btn)
        open_data_btn = QPushButton("Open data folder")
        open_data_btn.clicked.connect(lambda: self._open_folder(DATA_DIR))
        dev_buttons.addWidget(open_data_btn)
        reset_onboarding_btn = QPushButton("Reset onboarding")
        reset_onboarding_btn.clicked.connect(self.reset_onboarding)
        dev_buttons.addWidget(reset_onboarding_btn)
        dev_buttons.addStretch()
        panel_layout.addLayout(dev_buttons)
        panel_layout.addWidget(QLabel("Developer log (this session only):"))
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(160)
        panel_layout.addWidget(self.log_view)
        log_buttons = QHBoxLayout()
        refresh_log_btn = QPushButton("Refresh log")
        refresh_log_btn.clicked.connect(self.refresh_log)
        log_buttons.addWidget(refresh_log_btn)
        clear_log_btn = QPushButton("Clear log")
        clear_log_btn.clicked.connect(self.clear_log)
        log_buttons.addWidget(clear_log_btn)
        log_buttons.addStretch()
        panel_layout.addLayout(log_buttons)
        developer_layout.addWidget(self.developer_panel)
        layout.addWidget(developer)

        layout.addStretch()
        self.refresh_interfaces()
        self.load()

    def _developer_toggled(self, enabled):
        self.developer_panel.setVisible(bool(enabled))
        if enabled:
            self.refresh_log()

    def refresh_log(self):
        self.log_view.setPlainText(
            "\n".join(devlog.entries()) or "No developer log entries yet.")

    def clear_log(self):
        devlog.clear()
        self.refresh_log()

    def copy_diagnostics(self):
        try:
            from PySide6 import __version__ as pyside_version
        except Exception:  # pragma: no cover
            pyside_version = "unknown"
        text = "\n".join([
            f"Wi-Fi Security Suite {TOOL_VERSION}",
            f"OS: {platform.platform()}",
            f"Python: {sys.version.split()[0]}",
            f"PySide6: {pyside_version}",
            f"Data dir: {DATA_DIR}",
            f"Reports dir: {REPORTS_DIR}",
            f"Developer mode: {self.developer_cb.isChecked()}",
            f"Demo data: {self.demo_cb.isChecked()}",
        ])
        QApplication.clipboard().setText(text)
        QMessageBox.information(
            self, "Diagnostics copied",
            "Diagnostics were copied to the clipboard. They contain no "
            "network names, addresses, or credentials.")

    def _open_folder(self, path):
        os.makedirs(path, exist_ok=True)
        if sys.platform.startswith("win"):
            os.startfile(path)  # noqa: S606
        elif sys.platform == "darwin":
            import subprocess

            subprocess.Popen(["open", path])
        else:
            import subprocess

            subprocess.Popen(["xdg-open", path])

    def reset_onboarding(self):
        settings_service.save_settings({"onboarding_complete": False})
        QMessageBox.information(
            self, "Onboarding reset",
            "The first-run guide will show again next time the app starts.")

    def refresh_interfaces(self):
        selected = self.default_interface_box.currentData()
        if selected is None:
            selected = settings_service.load_settings()["default_interface"]
        interfaces = scanner.get_wifi_interfaces()
        self.default_interface_box.clear()
        self.default_interface_box.addItem("Automatic (first available)", "")
        for interface in interfaces:
            self.default_interface_box.addItem(interface, interface)
        if selected and selected not in interfaces:
            self.default_interface_box.addItem(
                f"{selected} (currently unavailable)", selected)
        index = self.default_interface_box.findData(selected or "")
        self.default_interface_box.setCurrentIndex(max(index, 0))

    def load(self):
        s = settings_service.load_settings()
        interface_index = self.default_interface_box.findData(
            s["default_interface"])
        self.default_interface_box.setCurrentIndex(max(interface_index, 0))
        self.theme_box.setCurrentIndex(
            max(self.theme_box.findData(s["theme"]), 0))
        self.density_box.setCurrentText(s["density"])
        self.font_size_box.setValue(int(s.get("font_size", 13)))
        start_index = self.start_page_box.findText(s.get("start_page", "Dashboard"))
        self.start_page_box.setCurrentIndex(max(start_index, 0))
        self.anonymize_cb.setChecked(bool(s.get("anonymize_exports_default", True)))
        self.confirm_reveal_cb.setChecked(
            bool(s.get("confirm_password_reveal", True)))
        self.new_device_alerts_cb.setChecked(
            bool(s.get("new_device_alerts", True)))
        self.disconnect_alerts_cb.setChecked(
            bool(s.get("disconnect_alerts", True)))
        self.evil_twin_alerts_cb.setChecked(
            bool(s.get("evil_twin_alerts", True)))
        self.updates_cb.setChecked(s["update_on_startup"])
        self.developer_cb.setChecked(bool(s.get("developer_mode", False)))
        self.verbose_cb.setChecked(bool(s.get("verbose_logging", False)))
        self.demo_cb.setChecked(bool(s.get("demo_data", False)))
        self._developer_toggled(self.developer_cb.isChecked())

    def save(self):
        previous_default = settings_service.load_settings()["default_interface"]
        default_interface = self.default_interface_box.currentData() or ""
        settings_service.save_settings({
            "theme": self.theme_box.currentData() or "dev_cyan",
            "density": self.density_box.currentText(),
            "font_size": self.font_size_box.value(),
            "start_page": self.start_page_box.currentText(),
            "anonymize_exports_default": self.anonymize_cb.isChecked(),
            "confirm_password_reveal": self.confirm_reveal_cb.isChecked(),
            "developer_mode": self.developer_cb.isChecked(),
            "verbose_logging": self.verbose_cb.isChecked(),
            "demo_data": self.demo_cb.isChecked(),
            "new_device_alerts": self.new_device_alerts_cb.isChecked(),
            "disconnect_alerts": self.disconnect_alerts_cb.isChecked(),
            "evil_twin_alerts": self.evil_twin_alerts_cb.isChecked(),
            "update_on_startup": self.updates_cb.isChecked(),
            "default_interface": default_interface,
        })
        devlog.set_enabled(
            self.developer_cb.isChecked() and self.verbose_cb.isChecked())
        devlog.log("Settings saved")
        if default_interface != previous_default:
            self.default_interface_changed.emit(default_interface)
        if self._window and hasattr(self._window, "apply_theme"):
            self._window.apply_theme()
        QMessageBox.information(self, "Saved", "Settings saved.")

    def check_updates(self):
        if self.worker and self.worker.isRunning():
            return
        self.worker = UpdateWorker(force=True)
        self.worker.finished_ok.connect(self.on_update)
        self.worker.failed.connect(
            lambda tb: QMessageBox.critical(self, "Error", tb))
        self.worker.start()

    def on_update(self, status):
        if status == "updated":
            if self._window and hasattr(self._window, "prompt_restart_after_update"):
                self._window.prompt_restart_after_update()
            else:
                QMessageBox.information(
                    self,
                    "Updates applied",
                    "The update is on disk. Close and reopen the app to load it.",
                )
        elif status.startswith("update-scheduled:"):
            QMessageBox.information(
                self,
                "Update ready",
                "The verified update is staged. The app will close and restart "
                "to complete installation.",
            )
            if self._window and hasattr(self._window, "exit_for_update"):
                self._window.exit_for_update()
        elif status.startswith("failed:"):
            QMessageBox.warning(self, "Update failed", status)
        else:
            QMessageBox.information(self, "Updates", f"Status: {status}.")

    def export_clean_report(self):
        try:
            history = scan_history.load_history()
        except scan_history.ScanHistoryError as error:
            QMessageBox.critical(self, "Could not export report", str(error))
            return
        if not history:
            QMessageBox.information(
                self, "No scan history", "Run a scan before exporting a report.")
            return
        try:
            path = save_clean_security_passport(history)
        except OSError as error:
            QMessageBox.critical(
                self, "Could not export report", f"Could not save report:\n{error}")
            return
        QMessageBox.information(
            self,
            "Clean report saved",
            f"An anonymized report was saved locally:\n{path}\n\n"
            "Network names and BSSIDs were removed.",
        )

    def clear_scan_history(self):
        answer = QMessageBox.question(
            self,
            "Clear scan history",
            "Delete all locally saved scan snapshots? Previously exported reports "
            "will remain. This cannot be undone.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            scan_history.clear_history()
        except scan_history.ScanHistoryError as error:
            QMessageBox.critical(self, "Could not clear scan history", str(error))
            return
        self.history_cleared.emit()
        QMessageBox.information(
            self, "Scan history cleared", "Local scan history was deleted.")

    def export_support_bundle(self):
        answer = QMessageBox.question(
            self,
            "Export support bundle",
            "The bundle includes app/system versions, optional-tool availability, "
            "and allow-listed scanner failure events. It excludes raw logs, SSIDs, "
            "BSSIDs, IP addresses, saved profiles, credentials, and full tool paths. "
            "Review the exported JSON before sharing it.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        default_name = (
            f"wifisec_support_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save support bundle",
            os.path.join(REPORTS_DIR, default_name),
            "JSON files (*.json)",
        )
        if not path:
            return
        try:
            saved_path = save_support_bundle(path)
        except SupportBundleError as error:
            QMessageBox.critical(self, "Could not export support bundle", str(error))
            return
        QMessageBox.information(
            self,
            "Support bundle saved",
            f"The privacy-filtered bundle was saved locally:\n{saved_path}",
        )

    def create_local_backup(self):
        default_name = (
            f"wifisec_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            ".wifisec-backup.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Back up settings and scan history",
            os.path.join(REPORTS_DIR, default_name),
            "Wi-Fi Security Suite backup (*.wifisec-backup.json)",
        )
        if not path:
            return
        try:
            saved_path = save_backup(path)
        except LocalBackupError as error:
            QMessageBox.critical(self, "Could not create backup", str(error))
            return
        QMessageBox.information(
            self,
            "Backup saved",
            f"Settings and scan history were saved locally:\n{saved_path}\n\n"
            "The backup includes observed SSIDs, BSSIDs, and any custom wordlist "
            "path. Keep it somewhere private and review it before sharing.",
        )

    def restore_local_backup(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Restore settings and scan history",
            "",
            "Wi-Fi Security Suite backup (*.wifisec-backup.json);;JSON files (*.json)",
        )
        if not path:
            return
        try:
            preview = inspect_backup(path)
        except LocalBackupError as error:
            QMessageBox.critical(self, "Could not read backup", str(error))
            return

        answer = QMessageBox.question(
            self,
            "Restore local backup?",
            f"Backup created: {preview['created_at']}\n"
            f"Settings entries: {len(preview['settings_keys'])}\n"
            f"Scan snapshots: {preview['snapshots']}\n"
            f"Network observations: {preview['network_observations']}\n\n"
            "Restoring replaces current settings and scan history. The backup "
            "contains observed network names and BSSIDs. Continue?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            restore_backup(path)
        except LocalBackupError as error:
            QMessageBox.critical(self, "Could not restore backup", str(error))
            return
        self.default_interface_box.clear()
        self.refresh_interfaces()
        self.load()
        self.default_interface_changed.emit(
            settings_service.load_settings()["default_interface"]
        )
        if self._window and hasattr(self._window, "apply_theme"):
            self._window.apply_theme()
        self.history_restored.emit()
        QMessageBox.information(
            self, "Backup restored", "Settings and scan history were restored.")
