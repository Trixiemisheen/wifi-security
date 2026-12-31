"""Overview page: platform, privileges, tool availability, capability matrix."""
import os
import subprocess
import sys
from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from wifisec.core.config import REPORTS_DIR, TOOL_VERSION
from wifisec.core.scanner import IS_WINDOWS, get_wifi_interfaces
from wifisec.core.toolchain import (
    INSTALL_HINTS,
    LINUX_TOOLS,
    WINDOWS_TOOLS,
    ensure_tools_dir,
    tool_report,
)
from wifisec.services import settings as settings_service
from wifisec.services.admin_check import is_admin, privilege_warning
from wifisec.services.elevation import (
    ElevationError,
    elevation_supported,
    launch_elevated,
)
from wifisec.ui.workers import HealthCheckWorker, HealthReportWorker, PingMonitorWorker


class Sparkline(QWidget):
    """Tiny latency history graph; gaps mark lost replies."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._history = []
        self.setMinimumHeight(44)

    def set_history(self, history):
        self._history = list(history)[-60:]
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        width, height = self.width(), self.height()
        painter.setPen(QPen(QColor("#5b7a8c"), 1))
        painter.drawLine(0, height - 6, width, height - 6)
        values = [v for v in self._history if v is not None]
        if not values:
            painter.drawText(4, 18, "No replies yet")
            return
        peak = max(max(values) * 1.2, 10.0)
        step = width / max(1, len(self._history) - 1)
        painter.setPen(QPen(QColor("#2dd4bf"), 2))
        previous = None
        for index, value in enumerate(self._history):
            if value is None:
                previous = None
                continue
            point = (index * step, height - 6 - (value / peak) * (height - 16))
            if previous is not None:
                painter.drawLine(int(previous[0]), int(previous[1]),
                                 int(point[0]), int(point[1]))
            previous = point


class DashboardPage(QWidget):
    navigation_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.ping_worker = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setObjectName("dashboard_scroll")
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.NoFrame)
        content = QWidget()
        content.setObjectName("dashboard_content")
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(26, 22, 26, 22)
        content_layout.setSpacing(14)
        scroll.setWidget(content)
        layout.addWidget(scroll)

        self.warning = QLabel(privilege_warning())
        self.warning.setObjectName("banner")
        self.warning.setVisible(bool(privilege_warning()))
        content_layout.addWidget(self.warning)

        hero = QFrame()
        hero.setObjectName("dashboard_hero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(20, 17, 20, 17)
        hero_text = QVBoxLayout()
        hero_text.setSpacing(5)
        welcome = QLabel("Your Wi-Fi, made visible.")
        welcome.setObjectName("hero_title")
        welcome_copy = QLabel(
            "A local-first workspace to understand and improve the security "
            "of the networks around you."
        )
        welcome_copy.setObjectName("hero_copy")
        welcome_copy.setWordWrap(True)
        hero_text.addWidget(welcome)
        hero_text.addWidget(welcome_copy)
        hero_layout.addLayout(hero_text, 1)
        version = QLabel(f"VERSION  {TOOL_VERSION}")
        version.setObjectName("eyebrow")
        version.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        hero_layout.addWidget(version)
        content_layout.addWidget(hero)

        health_card = QFrame()
        health_card.setObjectName("health_card")
        health_layout = QVBoxLayout(health_card)
        health_layout.setContentsMargins(16, 14, 16, 14)
        health_layout.setSpacing(10)

        health_header = QHBoxLayout()
        health_heading = QVBoxLayout()
        health_heading.setSpacing(3)
        health_title = QLabel("Wi-Fi health check")
        health_title.setObjectName("health_title")
        health_intro = QLabel(
            "A fresh passive scan and read-only connection checks. "
            "Network names and addresses are not shown."
        )
        health_intro.setObjectName("muted_text")
        health_intro.setWordWrap(True)
        health_heading.addWidget(health_title)
        health_heading.addWidget(health_intro)
        health_header.addLayout(health_heading, 1)
        self.health_check_status = QLabel("Not checked")
        self.health_check_status.setObjectName("health_status")
        health_header.addWidget(self.health_check_status)
        self.health_check_button = QPushButton("Check this Wi-Fi")
        self.health_check_button.setProperty("variant", "primary")
        self.health_check_button.clicked.connect(self.run_health_check)
        health_header.addWidget(self.health_check_button)
        health_layout.addLayout(health_header)

        metrics = QHBoxLayout()
        metrics.setSpacing(8)
        self.health_metrics = {}
        for key, title in (
            ("connection", "CURRENT LINK"),
            ("nearby", "NEARBY ACCESS POINTS"),
            ("security", "NEARBY SECURITY FLAGS"),
            ("gateway", "GATEWAY"),
        ):
            metric = QFrame()
            metric.setObjectName("health_metric")
            metric_layout = QVBoxLayout(metric)
            metric_layout.setContentsMargins(10, 8, 10, 8)
            metric_layout.setSpacing(3)
            metric_title = QLabel(title)
            metric_title.setObjectName("eyebrow")
            value = QLabel("—")
            value.setObjectName("health_metric_value")
            value.setWordWrap(True)
            detail = QLabel("")
            detail.setObjectName("muted_text")
            detail.setWordWrap(True)
            metric_layout.addWidget(metric_title)
            metric_layout.addWidget(value)
            metric_layout.addWidget(detail)
            metrics.addWidget(metric, 1)
            self.health_metrics[key] = (value, detail)
        health_layout.addLayout(metrics)

        self.health_advice = QLabel(
            "Nearby security flags refer to networks in scan range, not necessarily "
            "your network. Only make changes to networks you administer."
        )
        self.health_advice.setObjectName("health_advice")
        self.health_advice.setWordWrap(True)
        health_layout.addWidget(self.health_advice)

        health_links = QHBoxLayout()
        self.channel_details_button = QPushButton("Open channel analysis")
        self.channel_details_button.clicked.connect(
            lambda: self.navigation_requested.emit("Channel Congestion")
        )
        self.connection_details_button = QPushButton("Open connection diagnostics")
        self.connection_details_button.clicked.connect(
            lambda: self.navigation_requested.emit("Connection Diagnostics")
        )
        health_links.addWidget(self.channel_details_button)
        health_links.addWidget(self.connection_details_button)
        health_links.addStretch()
        health_layout.addLayout(health_links)
        content_layout.addWidget(health_card)


        twin_card = QFrame()
        twin_card.setObjectName("evil_twin_card")
        twin_layout = QVBoxLayout(twin_card)
        twin_layout.setContentsMargins(16, 14, 16, 14)
        twin_layout.setSpacing(8)
        twin_header = QHBoxLayout()
        twin_heading = QVBoxLayout()
        twin_heading.setSpacing(3)
        twin_title = QLabel("Evil-Twin Detector")
        twin_title.setObjectName("health_title")
        twin_intro = QLabel(
            "Watches for impostor access points using a network name you "
            "already know. The baseline is learned locally from the access "
            "point you connect to.")
        twin_intro.setObjectName("muted_text")
        twin_intro.setWordWrap(True)
        twin_heading.addWidget(twin_title)
        twin_heading.addWidget(twin_intro)
        twin_header.addLayout(twin_heading, 1)
        self.twin_status = QLabel("No baseline yet")
        self.twin_status.setObjectName("health_status")
        self.twin_status.setWordWrap(True)
        twin_header.addWidget(self.twin_status)
        twin_layout.addLayout(twin_header)
        self.twin_detail = QLabel("")
        self.twin_detail.setObjectName("health_advice")
        self.twin_detail.setWordWrap(True)
        twin_layout.addWidget(self.twin_detail)
        twin_links = QHBoxLayout()
        self.twin_journal_button = QPushButton("Open Scan Journal")
        self.twin_journal_button.clicked.connect(
            lambda: self.navigation_requested.emit("Scan Journal"))
        twin_links.addWidget(self.twin_journal_button)
        twin_links.addStretch()
        twin_layout.addLayout(twin_links)
        content_layout.addWidget(twin_card)

        ping_card = QFrame()
        ping_card.setObjectName("ping_card")
        ping_layout = QVBoxLayout(ping_card)
        ping_layout.setContentsMargins(16, 14, 16, 14)
        ping_layout.setSpacing(10)
        ping_header = QHBoxLayout()
        ping_heading = QVBoxLayout()
        ping_title = QLabel("Live latency (ping)")
        ping_title.setObjectName("ping_title")
        ping_intro = QLabel(
            "Gateway vs public host, once a second. Latency shows stability; "
            "use Throughput Test for bandwidth.")
        ping_intro.setObjectName("muted_text")
        ping_intro.setWordWrap(True)
        ping_heading.addWidget(ping_title)
        ping_heading.addWidget(ping_intro)
        ping_header.addLayout(ping_heading, 1)
        self.ping_status = QLabel("Stopped")
        self.ping_status.setObjectName("health_status")
        ping_header.addWidget(self.ping_status)
        self.ping_button = QPushButton("Start ping monitor")
        self.ping_button.setProperty("variant", "primary")
        self.ping_button.clicked.connect(self.toggle_ping_monitor)
        ping_header.addWidget(self.ping_button)
        ping_layout.addLayout(ping_header)
        self.ping_metrics = {}
        ping_row = QHBoxLayout()
        ping_row.setSpacing(8)
        for key, title in (("gateway", "GATEWAY"), ("public", "PUBLIC 1.1.1.1")):
            metric = QFrame()
            metric.setObjectName("ping_metric")
            metric_layout = QVBoxLayout(metric)
            metric_layout.setContentsMargins(10, 8, 10, 8)
            label = QLabel(title)
            label.setObjectName("eyebrow")
            value = QLabel("—")
            value.setObjectName("ping_metric_value")
            detail = QLabel("Press Start")
            detail.setObjectName("muted_text")
            detail.setWordWrap(True)
            metric_layout.addWidget(label)
            metric_layout.addWidget(value)
            metric_layout.addWidget(detail)
            ping_row.addWidget(metric, 1)
            self.ping_metrics[key] = (value, detail)
        ping_layout.addLayout(ping_row)
        self.ping_sparkline = Sparkline()
        ping_layout.addWidget(self.ping_sparkline)
        content_layout.addWidget(ping_card)

        overview = QHBoxLayout()
        overview.setSpacing(14)
        box = QGroupBox("System")
        self.form = QFormLayout(box)
        self.host_label = QLabel()
        self.admin_label = QLabel()
        self.mode_label = QLabel()
        self.mode_label.setWordWrap(True)
        self.form.addRow("Interfaces:", self.host_label)
        self.form.addRow("Admin/root:", self.admin_label)
        self.form.addRow("Mode:", self.mode_label)
        overview.addWidget(box, 1)

        self.tools_box = QGroupBox("Capabilities")
        self.tools_layout = QFormLayout(self.tools_box)
        overview.addWidget(self.tools_box, 2)
        content_layout.addLayout(overview)

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        open_tools = QPushButton("Open tools folder")
        open_tools.clicked.connect(self.open_tools_folder)
        self.health_report_button = QPushButton("Create Wi-Fi health report")
        self.health_report_button.setProperty("variant", "primary")
        self.health_report_button.clicked.connect(self.create_health_report)
        self.elevate_button = QPushButton()
        self.elevate_button.clicked.connect(self.run_elevated)
        buttons.addWidget(refresh)
        buttons.addWidget(open_tools)
        buttons.addWidget(self.health_report_button)
        self.extended_seconds = QSpinBox()
        self.extended_seconds.setRange(0, 600)
        self.extended_seconds.setValue(60)
        self.extended_seconds.setSuffix("s survey")
        self.extended_seconds.setToolTip(
            "Extended Survey duration for the health report "
            "(0 = single snapshot). Repeated scans; cancellable.")
        buttons.addWidget(self.extended_seconds)
        self.cancel_report_button = QPushButton("Cancel survey")
        self.cancel_report_button.setVisible(False)
        self.cancel_report_button.clicked.connect(self.cancel_health_report)
        buttons.addWidget(self.cancel_report_button)
        buttons.addWidget(self.elevate_button)
        buttons.addStretch()
        content_layout.addLayout(buttons)

        self.health_report_status = QLabel(
            "The health report uses a fresh local scan and omits network identifiers."
        )
        self.health_report_status.setWordWrap(True)
        content_layout.addWidget(self.health_report_status)

        hint = QLabel(
            "Windows design: capture on Windows (netsh trace, experimental) or import "
            "captures from Linux/phone, then crack natively with hashcat (GPU) and "
            "auto-install the WLAN profile. Drop .exe builds into tools/ and they are "
            "detected automatically.")
        hint.setWordWrap(True)
        content_layout.addWidget(hint)
        content_layout.addStretch()

        self.refresh()

    def refresh_evil_twin(self):
        """Update the Evil-Twin card from the latest scan + baseline."""
        from wifisec.core import evil_twin as twin_core
        from wifisec.services import evil_twin as twin_service
        from wifisec.services import scan_history

        current = settings_service.load_settings()
        if current.get("developer_mode") and current.get("demo_data"):
            from wifisec.core.demo_data import DEMO_NETWORKS, DEMO_TWIN_BASELINE

            findings = twin_core.assess_networks(
                DEMO_NETWORKS, DEMO_TWIN_BASELINE)
            prefix = "Demo data: "
        else:
            try:
                history = scan_history.load_history()
            except scan_history.ScanHistoryError:
                history = []
            if not history:
                self.twin_status.setText("No scans yet")
                self.twin_detail.setText(
                    "Run a scan and the detector will compare what it sees "
                    "with the access points it knows for your network. "
                    + twin_core.LIMIT_NOTE)
                return
            findings, state = twin_service.assess_latest(
                history[-1]["networks"])
            if not state["networks"]:
                self.twin_status.setText("Learning baseline")
                self.twin_detail.setText(
                    "Connect to your Wi-Fi and run a scan; the detector "
                    "learns your real access point first, then flags "
                    "impostors using its name. " + twin_core.LIMIT_NOTE)
                return
            prefix = ""
        summary = twin_core.summarise(findings)
        counts = summary["counts"]
        if counts[twin_core.LIKELY_TWIN]:
            self.twin_status.setText(
                f"{prefix}Likely evil twin ({counts[twin_core.LIKELY_TWIN]})")
        elif counts[twin_core.WATCH]:
            self.twin_status.setText(
                f"{prefix}Watch ({counts[twin_core.WATCH]} new AP)")
        else:
            self.twin_status.setText(f"{prefix}Clear")
        flagged = [f for f in findings
                   if f["verdict"] != twin_core.CLEAR]
        if flagged:
            detail = "\n".join(
                twin_core.format_finding(f) for f in flagged[:3])
        else:
            detail = ("No impostor signs in the latest scan for the "
                      "network names the detector knows.")
        self.twin_detail.setText(detail + "\n" + twin_core.LIMIT_NOTE)

    def run_health_check(self):
        if self.worker and self.worker.isRunning():
            return
        interfaces = get_wifi_interfaces()
        preferred = settings_service.load_settings()["default_interface"]
        interface = preferred if preferred in interfaces else (
            interfaces[0] if interfaces else None
        )
        if not interface:
            self.health_check_status.setText("No Wi-Fi adapter")
            self.health_advice.setText(
                "Enable or connect a Wi-Fi adapter, then try the health check again."
            )
            return

        self.health_check_button.setEnabled(False)
        self.health_report_button.setEnabled(False)
        self.health_check_button.setText("Checking...")
        self.health_check_status.setText(f"Checking {interface}")
        self.health_advice.setText(
            "Collecting a fresh passive scan and read-only connection details..."
        )
        self.worker = HealthCheckWorker(interface)
        self.worker.finished_ok.connect(self.show_health_snapshot)
        self.worker.failed.connect(self.on_health_check_error)
        self.worker.finished.connect(self.on_health_check_done)
        self.worker.start()

    def show_health_snapshot(self, snapshot):
        connection_value, connection_detail = self.health_metrics["connection"]
        connection_value.setText(snapshot["connection"])
        connection_detail.setText(snapshot["link_details"])

        nearby_value, nearby_detail = self.health_metrics["nearby"]
        nearby_value.setText(str(snapshot["nearby_count"]))
        nearby_detail.setText("Access points observed in a passive scan")

        security_value, security_detail = self.health_metrics["security"]
        security_value.setText(
            f"{snapshot['open_count']} open / {snapshot['legacy_count']} legacy"
        )
        security_detail.setText("Nearby observations; not attributed to your network")

        gateway_value, gateway_detail = self.health_metrics["gateway"]
        gateway_value.setText(snapshot["gateway"])
        gateway_detail.setText(f"DNS: {snapshot['dns']}")

        recommendations = "\n".join(
            f"- {item}" for item in snapshot["recommendations"]
        )
        self.health_advice.setText(
            f"Channel observation: {snapshot['channel_advice']}\n{recommendations}"
        )
        self.health_check_status.setText("Snapshot complete")

    def on_health_check_error(self, _details):
        self.health_check_status.setText("Check failed")
        self.health_advice.setText(
            "The Wi-Fi health check could not complete. Check the adapter and try "
            "again, or open Connection Diagnostics for more detail."
        )
        QMessageBox.warning(
            self,
            "Wi-Fi health check failed",
            "The scan or a required local check could not complete. Try again or "
            "open Connection Diagnostics for more detail.",
        )

    def on_health_check_done(self):
        self.health_check_button.setEnabled(True)
        self.health_report_button.setEnabled(True)
        self.health_check_button.setText("Check this Wi-Fi")
        self.worker = None

    def create_health_report(self):
        if self.worker and self.worker.isRunning():
            return
        interfaces = get_wifi_interfaces()
        preferred = settings_service.load_settings()["default_interface"]
        interface = preferred if preferred in interfaces else (
            interfaces[0] if interfaces else None
        )
        filename = f"wifi_health_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Wi-Fi health report",
            os.path.join(REPORTS_DIR, filename),
            "Text files (*.txt)",
        )
        if not path:
            return

        self.health_report_button.setEnabled(False)
        self.health_check_button.setEnabled(False)
        seconds = self.extended_seconds.value()
        self.cancel_report_button.setVisible(bool(seconds))
        self.health_report_status.setText(
            f"Extended Survey running ({seconds}s, repeated scans)..."
            if seconds else "Collecting local Wi-Fi health details...")
        self.worker = HealthReportWorker(interface, self.extended_seconds.value())
        self.worker.finished_ok.connect(
            lambda report: self.save_health_report(path, report)
        )
        self.worker.failed.connect(self.on_health_report_error)
        self.worker.progress.connect(self.on_survey_progress)
        self.worker.finished.connect(self.on_health_report_done)
        self.worker.start()

    def save_health_report(self, path, report):
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as report_file:
                report_file.write(report)
        except OSError as error:
            self.health_report_status.setText("Could not save the health report.")
            QMessageBox.critical(
                self, "Could not save report", f"Could not save the report:\n{error}"
            )
            return
        self.health_report_status.setText(f"Health report saved locally: {path}")
        QMessageBox.information(
            self,
            "Health report saved",
            f"The report was saved locally:\n{path}\n\n"
            "Network names, BSSIDs, gateway addresses, and DNS server addresses "
            "are omitted.",
        )

    def on_health_report_error(self, details):
        self.health_report_status.setText("Could not collect the health report.")
        QMessageBox.critical(self, "Health report failed", details)

    def on_survey_progress(self, done, total, scans):
        self.health_report_status.setText(
            f"Extended Survey: {done}/{total}s, {scans} scan(s) so far...")

    def cancel_health_report(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.health_report_status.setText(
                "Cancelling survey; report will use scans collected so far...")

    def on_health_report_done(self):
        self.health_report_button.setEnabled(True)
        self.health_check_button.setEnabled(True)
        self.health_report_button.setText("Create Wi-Fi health report")
        self.cancel_report_button.setVisible(False)
        self.worker = None


    def toggle_ping_monitor(self):
        if self.ping_worker and self.ping_worker.isRunning():
            self.ping_worker.cancel()
            self.ping_status.setText("Stopping...")
            return
        interfaces = get_wifi_interfaces()
        preferred = settings_service.load_settings()["default_interface"]
        interface = preferred if preferred in interfaces else (
            interfaces[0] if interfaces else None)
        self.ping_worker = PingMonitorWorker(interface)
        self.ping_worker.sample.connect(self.show_ping_sample)
        self.ping_worker.finished.connect(self.on_ping_done)
        self.ping_worker.start()
        self.ping_button.setText("Stop ping monitor")
        self.ping_status.setText("Sampling every second")

    def show_ping_sample(self, results):
        for key in ("gateway", "public"):
            stats = results[key]
            value, detail = self.ping_metrics[key]
            current = stats["current_ms"]
            value.setText(f"{current:.0f} ms" if current is not None else "No reply")
            if stats["received"]:
                detail.setText(
                    f"avg {stats['average_ms']:.0f} ms · worst "
                    f"{stats['worst_ms']:.0f} ms · jitter "
                    f"{stats['jitter_ms'] or 0:.0f} ms · loss "
                    f"{stats['loss_percent']}%")
            else:
                detail.setText(
                    "Gateway unavailable — check the connection."
                    if key == "gateway" and not results.get("gateway_host")
                    else f"No replies yet · loss {stats['loss_percent']}% "
                         "(offline or ping blocked)")
        self.ping_sparkline.set_history(results["public"]["history"])

    def on_ping_done(self):
        self.ping_button.setText("Start ping monitor")
        self.ping_status.setText("Stopped")
        self.ping_worker = None

    def closeEvent(self, event):
        if self.ping_worker and self.ping_worker.isRunning():
            self.ping_worker.cancel()
            self.ping_worker.wait(3000)
        super().closeEvent(event)

    def refresh(self):
        self.refresh_evil_twin()
        ifaces = get_wifi_interfaces()
        self.host_label.setText(", ".join(ifaces) or "None found")
        elevated = is_admin()
        self.admin_label.setText("Yes" if elevated else "No")
        self.elevate_button.setEnabled(not elevated and elevation_supported())
        if elevated:
            self.elevate_button.setText("Already running elevated")
        elif elevation_supported():
            self.elevate_button.setText("Run as Administrator / root")
        else:
            self.elevate_button.setText("Elevation unavailable on this OS")
        if IS_WINDOWS:
            self.mode_label.setText(
                "Windows: scan, saved keys, open/stored-profile takeover, native "
                "GPU cracking, profile install + connect. Monitor-mode capture: "
                "experimental (passive only).")
        else:
            self.mode_label.setText("Linux: full capture + crack + connect pipeline.")

        while self.tools_layout.rowCount():
            self.tools_layout.removeRow(0)
        report = tool_report(WINDOWS_TOOLS if IS_WINDOWS else LINUX_TOOLS)
        for name, path in report.items():
            if path:
                lbl = QLabel(f"✔ {os.path.basename(path)}")
                lbl.setObjectName("tool_available")
                lbl.setToolTip(path)
            else:
                lbl = QLabel(f"✘ {name} — {INSTALL_HINTS.get(name, 'install it')}")
                lbl.setObjectName("tool_missing")
            lbl.setWordWrap(True)
            policy = lbl.sizePolicy()
            policy.setHorizontalPolicy(QSizePolicy.Ignored)
            lbl.setSizePolicy(policy)
            self.tools_layout.addRow(name, lbl)

    def open_tools_folder(self):
        path = ensure_tools_dir()
        try:
            if IS_WINDOWS:
                os.startfile(path)  # noqa: S606
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError:
            pass

    def run_elevated(self):
        if is_admin():
            self.refresh()
            return
        answer = QMessageBox.question(
            self,
            "Run with elevated privileges",
            "The operating system will request administrator/root authorization. "
            "A separate elevated app window will open; this window stays open. "
            "Enter credentials only in the OS prompt. WiFi Security Suite never "
            "asks for or stores your administrator password.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            launch_elevated()
        except ElevationError as error:
            QMessageBox.warning(self, "Could not run elevated", str(error))
            return
        QMessageBox.information(
            self,
            "Authorization requested",
            "The OS authorization prompt has been requested. If authorization "
            "succeeds, a separate elevated instance will open.",
        )