"""Manual, owner-focused Wi-Fi hardening guidance."""
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from wifisec.services import scan_history
from wifisec.services.fix_it_guide import build_fix_it_guide


class FixItPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        title = QLabel("Fix-It Guide")
        title.setObjectName("page_title")
        layout.addWidget(title)
        subtitle = QLabel("Plain-language fixes for the problems the suite finds.")
        subtitle.setObjectName("page_subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        note = QLabel(
            "Guidance is based on nearby scan observations, which may be public or "
            "belong to someone else. Only follow router steps for networks you own "
            "or administer. This guide never changes router settings.")
        note.setWordWrap(True)
        layout.addWidget(note)

        selector = QFormLayout()
        self.network_box = QComboBox()
        self.network_box.currentIndexChanged.connect(self.show_guide)
        selector.addRow("Observed network:", self.network_box)
        layout.addLayout(selector)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.steps_box = QGroupBox("Suggested checklist (progress is not saved)")
        self.steps_layout = QVBoxLayout(self.steps_box)
        layout.addWidget(self.steps_box)
        layout.addStretch()

        self.refresh()

    def refresh(self):
        try:
            history = scan_history.load_history()
        except scan_history.ScanHistoryError as error:
            self.network_box.clear()
            self.status_label.setText(str(error))
            self.summary_label.clear()
            self._clear_steps()
            return

        self.network_box.blockSignals(True)
        self.network_box.clear()
        networks = history[-1]["networks"] if history else []
        for index, network in enumerate(networks):
            name = str(network.get("ESSID") or "<hidden>")
            bssid = str(network.get("BSSID") or "BSSID unavailable")
            encryption = str(network.get("Encryption") or "Unknown")
            self.network_box.addItem(
                f"{name} — {bssid} — {encryption}",
                index,
            )
        self.network_box.blockSignals(False)

        if not history:
            self.status_label.setText(
                "No scan snapshots yet. Run a scan to get network-specific guidance.")
            self.summary_label.clear()
            self._clear_steps()
            return
        if not networks:
            self.status_label.setText(
                "The latest scan found no networks. Run another scan in range of "
                "the access point you want to assess.")
            self.summary_label.clear()
            self._clear_steps()
            return

        self.status_label.setText(
            "This is general configuration guidance, not a verification of router "
            "settings or a substitute for the manufacturer's instructions.")
        self.show_guide()

    def show_guide(self, _index=None):
        index = self.network_box.currentData()
        if index is None:
            return
        try:
            history = scan_history.load_history()
        except scan_history.ScanHistoryError as error:
            self.status_label.setText(str(error))
            self.summary_label.clear()
            self._clear_steps()
            return
        if not history or index >= len(history[-1]["networks"]):
            return

        network = history[-1]["networks"][index]
        guide = build_fix_it_guide(network)
        self.summary_label.setText(
            f"{guide['priority']}\n{guide['summary']}\n"
            "What a passive scan cannot verify: ownership, passphrase strength, "
            "firmware version, WPS state, or guest-device isolation.")
        self._clear_steps()
        for step in guide["steps"]:
            row = QHBoxLayout()
            checkbox = QCheckBox()
            checkbox.setToolTip("Check off when you have completed this step.")
            description = QLabel(step)
            description.setWordWrap(True)
            row.addWidget(checkbox, 0)
            row.addWidget(description, 1)
            self.steps_layout.addLayout(row)

    def _clear_steps(self):
        while self.steps_layout.count():
            item = self.steps_layout.takeAt(0)
            if item.layout():
                while item.layout().count():
                    child = item.layout().takeAt(0)
                    if child.widget():
                        child.widget().deleteLater()
            if item.widget():
                item.widget().deleteLater()
