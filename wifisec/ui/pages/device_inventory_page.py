"""Actionable local device inventory: label, trust, track, ping, guide.

Everything is local and legal: sightings come from the OS neighbor cache,
labels/trust/history persist on this device, pinging a selected device is
an ordinary ICMP echo, and removing a device is guided through the
router's own admin page (the only place blocking really happens). No ARP
spoofing, deauthentication, or NetCut-style kicking.
"""
from PySide6.QtCore import QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wifisec.core import diagnostics
from wifisec.core.ping_monitor import sample_ping
from wifisec.core.scanner import get_wifi_interfaces
from wifisec.services import alerts, device_registry
from wifisec.services import settings as settings_service
from wifisec.ui.presentation import GOOD, NEUTRAL
from wifisec.ui.workers import DeviceInventoryWorker, Worker

_COLUMNS = ("Device", "IP address", "MAC address", "Vendor", "Trust",
            "Last seen", "State")


def _trust_text(value):
    return {True: "Trusted", False: "Not recognised"}.get(value, "Unknown")


class DeviceInventoryPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.action_worker = None
        self.devices = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 22)
        layout.setSpacing(10)

        title = QLabel("Local Device Inventory")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel(
            "Name your devices, mark what you trust, track sightings over "
            "time, and get guided to your router to block anything unknown.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        actions = QHBoxLayout()
        self.refresh_button = QPushButton("Read local device cache")
        self.refresh_button.setProperty("variant", "primary")
        self.refresh_button.clicked.connect(self.refresh_inventory)
        actions.addWidget(self.refresh_button)
        self.ping_button = QPushButton("Ping selected")
        self.ping_button.clicked.connect(self.ping_selected)
        actions.addWidget(self.ping_button)
        self.label_button = QPushButton("Label device")
        self.label_button.clicked.connect(self.label_selected)
        actions.addWidget(self.label_button)
        self.trust_button = QPushButton("Mark trusted")
        self.trust_button.clicked.connect(
            lambda: self.set_trust_selected(True))
        actions.addWidget(self.trust_button)
        self.untrust_button = QPushButton("Not recognised")
        self.untrust_button.clicked.connect(
            lambda: self.set_trust_selected(False))
        actions.addWidget(self.untrust_button)
        actions.addStretch()
        layout.addLayout(actions)

        actions2 = QHBoxLayout()
        self.copy_ip_button = QPushButton("Copy IP")
        self.copy_ip_button.clicked.connect(lambda: self.copy_selected("ip"))
        actions2.addWidget(self.copy_ip_button)
        self.copy_mac_button = QPushButton("Copy MAC")
        self.copy_mac_button.clicked.connect(lambda: self.copy_selected("mac"))
        actions2.addWidget(self.copy_mac_button)
        self.router_button = QPushButton("Block via router admin…")
        self.router_button.clicked.connect(self.block_via_router)
        actions2.addWidget(self.router_button)
        actions2.addStretch()
        layout.addLayout(actions2)

        self.status_label = QLabel(
            "Read the local cache to view recently observed devices. "
            "Labels, trust marks and history are stored only on this device.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.table = QTableWidget(0, len(_COLUMNS))
        self.table.setHorizontalHeaderLabels(list(_COLUMNS))
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self.show_selected_detail)
        layout.addWidget(self.table, 1)

        self.detail_label = QLabel("")
        self.detail_label.setObjectName("muted_text")
        self.detail_label.setWordWrap(True)
        layout.addWidget(self.detail_label)
        self._set_actions_enabled(False)

    # -- helpers ---------------------------------------------------------
    def _set_actions_enabled(self, enabled):
        for button in (self.ping_button, self.label_button, self.trust_button,
                       self.untrust_button, self.copy_ip_button,
                       self.copy_mac_button, self.router_button):
            button.setEnabled(enabled)

    def selected_device(self):
        row = self.table.currentRow()
        if 0 <= row < len(self.devices):
            return self.devices[row]
        return None

    # -- inventory -------------------------------------------------------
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
        enriched = device_registry.record_observations(rows)
        # Remembered-but-absent devices stay visible as Offline/tracked.
        present = {device["mac"] for device in enriched}
        tracked = [device for device in device_registry.tracked_devices()
                   if device["mac"] not in present]
        self.devices = enriched + tracked
        self._render()
        online = len(enriched)
        self.status_label.setText(
            f"{online} device(s) in the local cache now; "
            f"{len(tracked)} remembered device(s) currently offline. "
            "Select a row to label, trust, ping, or block it.")
        if settings_service.load_settings().get("new_device_alerts", True):
            new_devices = [
                device for device in alerts.check_new_devices(rows)
                if device_registry.load_registry().get(
                    device_registry.normalise_mac(device.get("mac")), {}
                ).get("trusted") is not True
            ]
            if new_devices:
                names = ", ".join(
                    f"{d.get('mac', '?')} ({d.get('vendor') or 'unknown vendor'})"
                    for d in new_devices[:5])
                QMessageBox.warning(
                    self,
                    "New device on this network",
                    f"{len(new_devices)} device(s) not seen before: {names}. "
                    "Label and trust the ones you recognise; for the rest, "
                    "use 'Block via router admin' or change the Wi-Fi password.",
                )

    def _render(self):
        self.table.setRowCount(len(self.devices))
        for row, device in enumerate(self.devices):
            name = device.get("label") or device.get("hostname") or "—"
            values = (
                name, device.get("ip", ""), device.get("mac", ""),
                device.get("vendor", ""), _trust_text(device.get("trusted")),
                str(device.get("last_seen", ""))[:16].replace("T", " "),
                device.get("state", "") if device.get("online") else "Offline",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 6:
                    active = bool(device.get("online"))
                    item.setForeground(QBrush(QColor(GOOD if active else NEUTRAL)))
                if column == 4 and device.get("trusted") is True:
                    item.setForeground(QBrush(QColor(GOOD)))
                self.table.setItem(row, column, item)
        self.table.resizeColumnsToContents()
        self._set_actions_enabled(bool(self.devices))
        if self.devices and self.table.currentRow() < 0:
            self.table.selectRow(0)

    def show_selected_detail(self):
        device = self.selected_device()
        if not device:
            self.detail_label.setText("")
            return
        events = device.get("events") or []
        recent = "; ".join(
            f"{event['kind'].replace('_', ' ')} "
            f"{str(event.get('at', ''))[:16].replace('T', ' ')}"
            + (f" ({event['detail']})" if event.get("detail") else "")
            for event in events[-4:])
        ips = ", ".join(device.get("ips") or [device.get("ip", "")])
        self.detail_label.setText(
            f"First seen {str(device.get('first_seen', ''))[:16].replace('T', ' ')}"
            f" · IPs seen: {ips}"
            + (f" · Hostname: {device['hostname']}" if device.get("hostname") else "")
            + (f" · Recent: {recent}" if recent else ""))

    # -- actions ---------------------------------------------------------
    def label_selected(self):
        device = self.selected_device()
        if not device:
            return
        label, ok = QInputDialog.getText(
            self, "Label device",
            f"Name for {device['mac']} ({device.get('vendor', '')}):",
            text=device.get("label", ""))
        if ok:
            device_registry.set_label(device["mac"], label)
            device["label"] = label.strip()
            self._render()
            self.status_label.setText(f"Saved label for {device['mac']}.")

    def set_trust_selected(self, trusted):
        device = self.selected_device()
        if not device:
            return
        device_registry.set_trusted(device["mac"], trusted)
        device["trusted"] = trusted
        self._render()
        self.status_label.setText(
            f"{device['mac']} marked {_trust_text(trusted).lower()}.")

    def copy_selected(self, key):
        device = self.selected_device()
        if device and device.get(key):
            QApplication.clipboard().setText(str(device[key]))
            self.status_label.setText(f"Copied {key.upper()}: {device[key]}")

    def ping_selected(self):
        device = self.selected_device()
        if not device or (self.action_worker and self.action_worker.isRunning()):
            return
        ip, mac = device.get("ip", ""), device["mac"]
        self.ping_button.setEnabled(False)
        self.status_label.setText(f"Pinging {ip} and resolving its hostname...")

        def job():
            return {
                "mac": mac, "ip": ip, "ms": sample_ping(ip, timeout_ms=2000),
                "hostname": device_registry.resolve_hostname(ip),
            }

        self.action_worker = Worker(job)
        self.action_worker.finished_ok.connect(self.on_ping_result)
        self.action_worker.failed.connect(
            lambda details: self.status_label.setText(f"Ping failed: {details}"))
        self.action_worker.finished.connect(
            lambda: self.ping_button.setEnabled(True))
        self.action_worker.start()

    def on_ping_result(self, result):
        if result["hostname"]:
            device_registry.set_hostname(result["mac"], result["hostname"])
            for device in self.devices:
                if device["mac"] == result["mac"]:
                    device["hostname"] = result["hostname"]
            self._render()
        ms = result["ms"]
        self.status_label.setText(
            f"{result['ip']} replied in {ms:.0f} ms"
            + (f" · hostname {result['hostname']}" if result["hostname"] else "")
            if ms is not None else
            f"{result['ip']} did not reply (offline, asleep, or ping blocked)."
            + (f" Hostname: {result['hostname']}." if result["hostname"] else ""))

    def block_via_router(self):
        device = self.selected_device()
        if not device:
            return
        QApplication.clipboard().setText(device["mac"])
        interfaces = get_wifi_interfaces()
        preferred = settings_service.load_settings().get("default_interface", "")
        interface = preferred if preferred in interfaces else (
            interfaces[0] if interfaces else None)
        gateway = diagnostics.default_gateway(interface)
        opened = False
        if gateway:
            opened = QDesktopServices.openUrl(QUrl(f"http://{gateway}"))
        QMessageBox.information(
            self,
            "Block this device in your router",
            f"The MAC address {device['mac']} has been copied.\n\n"
            + (f"Your router admin page (http://{gateway}) "
               + ("was opened in your browser.\n" if opened
                  else "could not be opened automatically; type that "
                       "address into your browser.\n")
               if gateway else
               "Open your router admin page in your browser "
               "(often http://192.168.1.1 or http://192.168.0.1).\n")
            + "\nSign in, find Connected devices / Access control / MAC "
              "filtering, paste the MAC address, and block it. Changing "
              "the Wi-Fi password afterwards removes every unknown device "
              "at once.\n\nThis app does not kick devices itself: real "
              "blocking belongs in the router, and spoofing tricks would "
              "put your own connection at risk.")

    def on_error(self, details):
        self.status_label.setText("Could not read local device cache.")
        QMessageBox.warning(self, "Device inventory unavailable", details)

    def on_done(self):
        self.refresh_button.setEnabled(True)
        self.refresh_button.setText("Read local device cache")
