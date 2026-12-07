"""Standalone optional iperf3 client throughput test."""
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

from wifisec.ui.workers import ThroughputWorker


class ThroughputPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        layout = QVBoxLayout(self)

        title = QLabel("Local Throughput Test")
        title.setObjectName("page_title")
        layout.addWidget(title)
        note = QLabel(
            "Runs a short iperf3 client test to a private/local IP you enter. "
            "Start an iperf3 server on a device you control first (for example, "
            "run `iperf3 --server` there). The app does "
            "not install or start servers; test duration is capped at 30 seconds."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFormLayout()
        self.address_edit = QLineEdit()
        self.address_edit.setPlaceholderText("e.g. 192.168.1.20")
        form.addRow("Server IP:", self.address_edit)
        self.port_box = QSpinBox()
        self.port_box.setRange(1, 65535)
        self.port_box.setValue(5201)
        form.addRow("Port:", self.port_box)
        self.duration_box = QSpinBox()
        self.duration_box.setRange(1, 30)
        self.duration_box.setValue(5)
        self.duration_box.setSuffix(" seconds")
        form.addRow("Duration:", self.duration_box)
        layout.addLayout(form)

        self.run_button = QPushButton("Run throughput test")
        self.run_button.clicked.connect(self.start_test)
        layout.addWidget(self.run_button)
        self.status_label = QLabel("No throughput test has been run.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        layout.addStretch()

    def start_test(self):
        if self.worker and self.worker.isRunning():
            return
        address = self.address_edit.text().strip()
        if not address:
            QMessageBox.information(self, "Server IP required", "Enter a private server IP.")
            return
        self.run_button.setEnabled(False)
        self.run_button.setText("Testing...")
        self.status_label.setText("Running bounded iperf3 client test...")
        self.worker = ThroughputWorker(
            address,
            self.port_box.value(),
            self.duration_box.value(),
        )
        self.worker.finished_ok.connect(self.show_results)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_done)
        self.worker.start()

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
        self.run_button.setText("Run throughput test")
