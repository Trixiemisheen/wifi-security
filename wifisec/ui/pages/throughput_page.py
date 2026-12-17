"""Standalone paired local throughput test."""
from PySide6.QtWidgets import (
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from wifisec.ui.workers import ThroughputServerWorker, ThroughputWorker


class ThroughputPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.server_worker = None
        layout = QVBoxLayout(self)

        title = QLabel("Local Throughput Test")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Measure local network speed between your devices.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
        note = QLabel(
            "Built-in test between two WiFi Security Suite devices on your local "
            "network; iperf3 is not required. Start the temporary server on one "
            "device, then enter its private LAN IP and one-time key on the other. "
            "Tests last at most 30 seconds. The server accepts one authenticated "
            "test and closes automatically after five minutes. Allow private "
            "network access if your firewall asks. Enter the server device's IP, "
            "not the router's gateway address."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        self.server_status = QLabel(
            "No local test server is running. Start it on the device that will receive data."
        )
        self.server_status.setWordWrap(True)
        layout.addWidget(self.server_status)
        self.server_button = QPushButton("Start local test server")
        self.server_button.clicked.connect(self.start_server)
        layout.addWidget(self.server_button)
        self.stop_server_button = QPushButton("Stop local test server")
        self.stop_server_button.setEnabled(False)
        self.stop_server_button.clicked.connect(self.stop_server)
        layout.addWidget(self.stop_server_button)

        form = QFormLayout()
        self.address_edit = QLineEdit()
        self.address_edit.setPlaceholderText("e.g. 192.168.0.25")
        form.addRow("Peer device IP:", self.address_edit)
        self.port_box = QSpinBox()
        self.port_box.setRange(1, 65535)
        self.port_box.setValue(5201)
        form.addRow("Port:", self.port_box)
        self.token_edit = QLineEdit()
        self.token_edit.setPlaceholderText("Enter the key shown by the peer server")
        form.addRow("One-time key:", self.token_edit)
        self.duration_box = QSpinBox()
        self.duration_box.setRange(1, 30)
        self.duration_box.setValue(5)
        self.duration_box.setSuffix(" seconds")
        form.addRow("Duration:", self.duration_box)
        layout.addLayout(form)

        self.run_button = QPushButton("Run local throughput test")
        self.run_button.clicked.connect(self.start_test)
        layout.addWidget(self.run_button)
        self.status_label = QLabel("No throughput test has been run.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        layout.addStretch()

    def start_test(self):
        if (
            self.worker and self.worker.isRunning()
            or self.server_worker and self.server_worker.isRunning()
        ):
            return
        address = self.address_edit.text().strip()
        if not address:
            QMessageBox.information(self, "Peer IP required", "Enter the peer's private LAN IP.")
            return
        token = self.token_edit.text().strip()
        if not token:
            QMessageBox.information(
                self, "One-time key required", "Enter the key shown by the peer server.")
            return
        self.run_button.setEnabled(False)
        self.run_button.setText("Testing...")
        self.status_label.setText("Running bounded local throughput test...")
        self.worker = ThroughputWorker(
            address,
            self.port_box.value(),
            self.duration_box.value(),
            token,
        )
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

    def start_server(self):
        if (
            self.worker and self.worker.isRunning()
            or self.server_worker and self.server_worker.isRunning()
        ):
            return
        self.server_button.setEnabled(False)
        self.run_button.setEnabled(False)
        self.stop_server_button.setEnabled(True)
        self.server_status.setText("Starting a temporary local test server...")
        self.server_worker = ThroughputServerWorker(
            self.port_box.value(),
            parent=self,
        )
        self.server_worker.ready.connect(self.on_server_ready)
        self.server_worker.finished_ok.connect(self.on_server_finished)
        self.server_worker.failed.connect(self.on_server_error)
        self.server_worker.finished.connect(self.on_server_done)
        self.server_worker.start()

    def on_server_ready(self, info):
        self.server_status.setText(
            f"Listening on local interfaces at port {info['port']}. "
            "On the peer device, enter this device's private LAN IP and key:\n"
            f"{info['token']}"
        )
        self.token_edit.setText(info["token"])
        self.port_box.setValue(info["port"])

    def stop_server(self):
        if self.server_worker and self.server_worker.isRunning():
            self.stop_server_button.setEnabled(False)
            self.server_status.setText("Stopping the local test server...")
            self.server_worker.cancel()

    def on_server_finished(self, result):
        if result["status"] == "complete":
            self.server_status.setText(
                f"Server received {result['bytes_received']:,} bytes at "
                f"{result['megabits_per_second']:.2f} Mbit/s."
            )
        elif result["status"] == "expired":
            self.server_status.setText("The local test server expired after five minutes.")
        else:
            self.server_status.setText("The local test server stopped.")

    def on_server_error(self, details):
        self.server_status.setText("Could not start or complete the local test server.")
        QMessageBox.warning(self, "Local test server unavailable", details)

    def on_server_done(self):
        self.server_button.setEnabled(True)
        self.stop_server_button.setEnabled(False)
        self.run_button.setEnabled(True)

    def show_results(self, result):
        self.status_label.setText(
            f"{result['megabits_per_second']:.2f} Mbit/s "
            f"({result['direction']}) to {result['target']}:{result['port']} "
            f"over {result['duration']} seconds."
        )

    def on_error(self, details):
        self.status_label.setText("Throughput test did not complete.")
        QMessageBox.warning(self, "Throughput test unavailable", details)

    def on_done(self):
        self.run_button.setEnabled(True)
        self.run_button.setText("Run local throughput test")
