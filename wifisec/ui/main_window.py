"""Main window: sidebar + stacked pages, theme, startup update check."""
from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.config import TOOL_NAME, resource_path
from wifisec.core.scanner import IS_WINDOWS, get_wifi_interfaces
from wifisec.core.toolchain import LINUX_TOOLS, WINDOWS_TOOLS, tool_report
from wifisec.services import scan_reminder
from wifisec.services import settings as settings_service
from wifisec.services.admin_check import is_admin
from wifisec.services.app_restart import AppRestartError, start_replacement_process
from wifisec.ui.first_run_dialog import FirstRunDialog
from wifisec.ui.pages.adapter_capabilities_page import AdapterCapabilitiesPage
from wifisec.ui.pages.channel_analysis_page import ChannelAnalysisPage
from wifisec.ui.pages.cracker_page import CrackerPage
from wifisec.ui.pages.dashboard import DashboardPage
from wifisec.ui.pages.device_inventory_page import DeviceInventoryPage
from wifisec.ui.pages.diagnostics_page import ConnectionDiagnosticsPage
from wifisec.ui.pages.fix_it_page import FixItPage
from wifisec.ui.pages.journal_page import ScanJournalPage
from wifisec.ui.pages.password_page import PasswordPage
from wifisec.ui.pages.pentest_page import PentestPage
from wifisec.ui.pages.scanner_page import ScannerPage
from wifisec.ui.pages.settings_page import SettingsPage
from wifisec.ui.pages.signal_monitor_page import SignalMonitorPage
from wifisec.ui.pages.throughput_page import ThroughputPage
from wifisec.ui.sidebar import Sidebar
from wifisec.ui.theme import build_qss
from wifisec.ui.workers import UpdateWorker


class MainWindow(QMainWindow):
    _alert_message = Signal(str)

    def __init__(self, smoke_test=False):
        super().__init__()
        self.setWindowTitle(f"{TOOL_NAME}")
        self.setWindowIcon(
            QIcon(resource_path("packaging", "icons", "wifisec-suite.png"))
        )
        self.resize(1100, 700)

        self._settings = settings_service.load_settings()
        self._workers = []

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)

        self.sidebar = Sidebar()
        layout.addWidget(self.sidebar)

        workspace = QWidget()
        workspace_layout = QVBoxLayout(workspace)
        workspace_layout.setContentsMargins(0, 0, 0, 0)
        workspace_layout.setSpacing(0)

        header = QWidget()
        header.setObjectName("workspace_header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(24, 12, 24, 12)
        header_context = QVBoxLayout()
        header_context.setSpacing(2)
        eyebrow = QLabel("WIFI SECURITY WORKSPACE")
        eyebrow.setObjectName("eyebrow")
        self.current_page_label = QLabel()
        self.current_page_label.setObjectName("page_context")
        header_context.addWidget(eyebrow)
        header_context.addWidget(self.current_page_label)
        header_layout.addLayout(header_context)
        header_layout.addStretch()
        privacy_badge = QLabel("●  LOCAL-FIRST")
        privacy_badge.setObjectName("privacy_badge")
        header_layout.addWidget(privacy_badge)
        workspace_layout.addWidget(header)

        self.stack = QStackedWidget()
        self.stack.setObjectName("page_stack")
        self.scanner_page = ScannerPage()
        self.diagnostics_page = ConnectionDiagnosticsPage()
        self.adapter_capabilities_page = AdapterCapabilitiesPage()
        self.channel_analysis_page = ChannelAnalysisPage()
        self.device_inventory_page = DeviceInventoryPage()
        self.throughput_page = ThroughputPage()
        self.signal_monitor_page = SignalMonitorPage()
        self.journal_page = ScanJournalPage()
        self.fix_it_page = FixItPage()
        self.settings_page = SettingsPage(self)
        self.dashboard_page = DashboardPage()
        self.pages = [
            self.adapter_capabilities_page,
            self.channel_analysis_page,
            self.diagnostics_page,
            CrackerPage(),
            self.dashboard_page,
            self.fix_it_page,
            self.signal_monitor_page,
            self.device_inventory_page,
            PasswordPage(),
            PentestPage(),
            self.journal_page,
            self.scanner_page,
            self.settings_page,
            self.throughput_page,
        ]
        for page in self.pages:
            self._prepare_page_width(page)
            self.stack.addWidget(page)
        self.dashboard_page.navigation_requested.connect(self._select_page_named)
        self.scanner_page.journal_updated.connect(self.journal_page.refresh)
        self.scanner_page.journal_updated.connect(
            self.dashboard_page.refresh_evil_twin)
        self.scanner_page.journal_updated.connect(self.fix_it_page.refresh)
        self.journal_page.history_cleared.connect(self.fix_it_page.refresh)
        self.settings_page.default_interface_changed.connect(
            self.scanner_page.set_default_interface)
        self.settings_page.default_interface_changed.connect(
            self.diagnostics_page.set_default_interface)
        self.settings_page.default_interface_changed.connect(
            self.adapter_capabilities_page.set_default_interface)
        self.settings_page.default_interface_changed.connect(
            self.channel_analysis_page.set_default_interface)
        self.settings_page.default_interface_changed.connect(
            self.signal_monitor_page.set_default_interface)
        self.settings_page.history_cleared.connect(self.journal_page.refresh)
        self.settings_page.history_cleared.connect(self.fix_it_page.refresh)
        self.settings_page.history_restored.connect(self.journal_page.refresh)
        self.settings_page.history_restored.connect(self.fix_it_page.refresh)
        workspace_layout.addWidget(self.stack, 1)
        layout.addWidget(workspace, 1)
        self.setCentralWidget(central)

        self.sidebar.currentRowChanged.connect(self._select_page)
        self.sidebar.setCurrentRow(0)
        start_page = self._settings.get("start_page", "Dashboard")
        if start_page and start_page != "Dashboard":
            self._select_page_named(start_page)
        from wifisec.services import devlog

        devlog.set_enabled(
            bool(self._settings.get("developer_mode"))
            and bool(self._settings.get("verbose_logging")))

        self.apply_theme()
        self._alert_message.connect(self._show_alert)
        from wifisec.services.alerts import DisconnectTracker

        self._disconnect_tracker = DisconnectTracker()
        self._alert_timer = QTimer(self)
        self._alert_timer.setInterval(30_000)
        self._alert_timer.timeout.connect(self._poll_connection)
        if not smoke_test:
            self._alert_timer.start()
        if not smoke_test:
            self._start_update_check()
            QTimer.singleShot(0, self._show_startup_guides)

    @staticmethod
    def _prepare_page_width(page):
        for label in page.findChildren(QLabel):
            if label.objectName() in {"banner", "page_title"}:
                label.setWordWrap(True)
            if label.wordWrap():
                policy = label.sizePolicy()
                policy.setHorizontalPolicy(QSizePolicy.Ignored)
                label.setSizePolicy(policy)
        for combo in page.findChildren(QComboBox):
            combo.setSizeAdjustPolicy(
                QComboBox.AdjustToMinimumContentsLengthWithIcon
            )
            combo.setMinimumContentsLength(12)

    def _select_page(self, index):
        self.stack.setCurrentIndex(index)
        item = self.sidebar.item(index)
        if item:
            self.current_page_label.setText(item.text())

    def _select_page_named(self, page_name):
        for index in range(self.sidebar.count()):
            if self.sidebar.item(index).text() == page_name:
                self.sidebar.setCurrentRow(index)
                return

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "sidebar"):
            self.sidebar.set_compact(event.size().width() < 1000)

    def _poll_connection(self):
        """Sample the link in a thread; alert on disconnect bursts."""
        current = settings_service.load_settings()
        import threading

        def sample():
            try:
                from wifisec.core.diagnostics import read_wireless_link

                interface = current.get("default_interface") or (
                    get_wifi_interfaces() or [None])[0]
                if not interface:
                    return
                link = read_wireless_link(interface)
                connected = str(link.get("connection", "")).lower() == "connected"
                if connected:
                    # Existing 30s cadence, hidden commands only: learn
                    # the real access point for evil-twin detection.
                    from wifisec.services import evil_twin as twin_service

                    twin_service.record_connected(link)
                if not current.get("disconnect_alerts", True):
                    return
                alert = self._disconnect_tracker.observe(connected)
                if alert:
                    self._alert_message.emit(alert)
            except Exception:  # link unreadable: stay quiet
                return

        threading.Thread(target=sample, daemon=True).start()

    def _show_alert(self, message):
        self.statusBar().showMessage(message, 30_000)
        QMessageBox.warning(self, "Wi-Fi alert", message)

    def apply_theme(self):
        s = settings_service.load_settings()
        self.setStyleSheet(build_qss(s["theme"], s["density"], s.get("font_size", 13)))

    def _start_update_check(self):
        if not self._settings.get("update_on_startup", True):
            return
        worker = UpdateWorker()
        worker.finished_ok.connect(self._on_startup_update)
        worker.failed.connect(self._on_startup_update_error)
        self._workers.append(worker)
        worker.start()

    def _on_startup_update(self, status):
        if status.startswith("failed:"):
            self._on_startup_update_error(status.removeprefix("failed:").strip())
            return
        self._on_update(status)

    def _on_startup_update_error(self, details):
        self.statusBar().showMessage(
            f"Automatic update check failed; retry in Settings: {details}",
            15000,
        )

    def _on_update(self, status):
        if status == "updated":
            self.prompt_restart_after_update()
        elif status.startswith("update-available:"):
            version = status.split(":", 1)[1]
            answer = QMessageBox.question(
                self,
                "Update available",
                f"WiFi Security Suite {version} is available. Download and install it "
                "now? The app will close and restart after the verified package is "
                "staged.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes,
            )
            if answer == QMessageBox.Yes:
                self._install_release_update()
        elif status.startswith("update-scheduled:"):
            QMessageBox.information(
                self,
                "Update ready",
                "The verified update is staged. WiFi Security Suite will close, "
                "replace its application files, and restart.",
            )
            self.exit_for_update()
        elif status.startswith("failed:"):
            QMessageBox.warning(self, "Update failed", status)

    def _install_release_update(self):
        worker = UpdateWorker(force=True)
        worker.finished_ok.connect(self._on_update)
        worker.failed.connect(
            lambda details: QMessageBox.critical(self, "Update failed", details)
        )
        self._workers.append(worker)
        worker.start()

    def exit_for_update(self):
        self.close()
        app = QApplication.instance()
        if app:
            app.quit()

    def prompt_restart_after_update(self):
        answer = QMessageBox.question(
            self,
            "Updates applied",
            "The update is on disk. Restart WiFi Security Suite now to load it?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            start_replacement_process()
        except AppRestartError as error:
            QMessageBox.critical(
                self,
                "Could not restart",
                f"The update is installed, but the app could not restart:\n{error}\n\n"
                "Close and reopen the app manually to use the update.",
            )
            return
        self.close()
        app = QApplication.instance()
        if app:
            app.quit()

    def _show_first_run_guide(self):
        if self._settings.get("onboarding_complete", False):
            return

        tools = tool_report(WINDOWS_TOOLS if IS_WINDOWS else LINUX_TOOLS)
        dialog = FirstRunDialog(
            get_wifi_interfaces(),
            is_admin(),
            tools,
            self,
        )
        if dialog.exec() != QDialog.Accepted:
            return

        self._settings["onboarding_complete"] = True
        try:
            settings_service.save_settings(self._settings)
        except OSError as error:
            QMessageBox.warning(
                self,
                "Could not save setup status",
                f"The setup guide may appear again next launch:\n{error}",
            )

    def _show_startup_guides(self):
        self._show_first_run_guide()
        self._show_due_scan_reminder()

    def _show_due_scan_reminder(self):
        try:
            scheduled = scan_reminder.scheduled()
        except scan_reminder.ScanReminderError as error:
            QMessageBox.warning(self, "Invalid scan reminder", str(error))
            return
        if scheduled is None or not scan_reminder.is_due(scheduled):
            return

        try:
            scan_reminder.clear()
        except OSError as error:
            QMessageBox.warning(
                self,
                "Could not clear scan reminder",
                f"The reminder may appear again next launch:\n{error}",
            )
        QMessageBox.information(
            self,
            "Scan reminder",
            "Your local scan reminder is due. Run a new scan when convenient; "
            "this reminder does not send scan data anywhere.",
        )

    def closeEvent(self, event):
        for w in self._workers:
            if w.isRunning():
                w.cancel()
        for page in self.pages:
            for worker in (
                getattr(page, "worker", None),
                getattr(page, "server_worker", None),
            ):
                if worker and worker.isRunning():
                    worker.cancel()
                    if worker is getattr(self.throughput_page, "server_worker", None):
                        worker.wait(1000)
        self._workers.clear()
        super().closeEvent(event)


def run() -> int:
    """Console-script entry point."""
    import sys

    from PySide6.QtWidgets import QApplication

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()