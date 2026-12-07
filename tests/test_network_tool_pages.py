import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from wifisec.ui.pages.channel_analysis_page import ChannelAnalysisPage
from wifisec.ui.pages.device_inventory_page import DeviceInventoryPage
from wifisec.ui.pages.signal_monitor_page import SignalMonitorPage
from wifisec.ui.pages.throughput_page import ThroughputPage


def test_four_network_tools_have_separate_pages_and_controls(monkeypatch):
    from wifisec.core import scanner
    from wifisec.services import settings

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(scanner, "get_wifi_interfaces", lambda: ["wlan0"])
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": "wlan0"},
    )

    channel = ChannelAnalysisPage()
    inventory = DeviceInventoryPage()
    throughput = ThroughputPage()
    signal = SignalMonitorPage()

    assert channel.analyze_button.text() == "Scan and analyze"
    assert inventory.refresh_button.text() == "Read local device cache"
    assert throughput.address_edit.placeholderText() == "e.g. 192.168.1.20"
    assert throughput.duration_box.maximum() == 30
    assert signal.interface_box.currentText() == "wlan0"
    assert signal.duration_box.maximum() == 300

    for page in (channel, inventory, throughput, signal):
        page.close()
    del app
