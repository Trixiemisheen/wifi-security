import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from wifisec.ui.pages.adapter_capabilities_page import AdapterCapabilitiesPage
from wifisec.ui.pages.channel_analysis_page import ChannelAnalysisPage
from wifisec.ui.pages.device_inventory_page import DeviceInventoryPage
from wifisec.ui.pages.signal_monitor_page import SignalMonitorPage
from wifisec.ui.pages.throughput_page import ThroughputPage


def test_main_window_navigation_includes_adapter_capabilities(monkeypatch):
    from wifisec.core import scanner
    from wifisec.services import settings
    from wifisec.ui import main_window
    from wifisec.ui.sidebar import PAGES

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(scanner, "get_wifi_interfaces", lambda: [])
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": ""},
    )
    monkeypatch.setattr(main_window.MainWindow, "_start_update_check", lambda _self: None)
    monkeypatch.setattr(main_window.QTimer, "singleShot", lambda *_args: None)

    window = main_window.MainWindow()

    assert window.stack.count() == len(PAGES)
    assert [
        window.sidebar.item(index).text()
        for index in range(window.sidebar.count())
    ] == [name for name, _shortcut in PAGES]
    assert [name for name, _shortcut in PAGES] == sorted(
        name for name, _shortcut in PAGES
    )
    assert window.pages[0] is window.adapter_capabilities_page
    assert window.pages[-1] is window.throughput_page
    assert (
        window.sidebar.navigation.horizontalScrollBarPolicy()
        == Qt.ScrollBarAlwaysOff
    )
    assert not window.sidebar.item(0).icon().isNull()
    assert window.sidebar.item(0).toolTip() == "Adapter Capabilities (Ctrl+1)"
    assert window.sidebar.item(3).toolTip() == "Cracker"
    assert not window.windowIcon().isNull()
    assert window.current_page_label.text() == PAGES[0][0]
    window.sidebar.setCurrentRow(11)
    assert window.stack.currentWidget() is window.scanner_page
    assert window.current_page_label.text() == "Scanner"
    window.dashboard_page.navigation_requested.emit("Channel Congestion")
    assert window.stack.currentWidget() is window.channel_analysis_page

    window.close()
    del app


def test_main_window_smoke_mode_skips_startup_network_work(monkeypatch):
    from wifisec.core import scanner
    from wifisec.services import settings
    from wifisec.ui import main_window

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(scanner, "get_wifi_interfaces", lambda: [])
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": ""},
    )
    monkeypatch.setattr(
        main_window.MainWindow,
        "_start_update_check",
        lambda _self: (_ for _ in ()).throw(AssertionError("updater started")),
    )
    monkeypatch.setattr(
        main_window.QTimer,
        "singleShot",
        lambda *_args: (_ for _ in ()).throw(AssertionError("startup guide scheduled")),
    )

    window = main_window.MainWindow(smoke_test=True)

    assert window.stack.count() == len(window.pages)
    window.close()
    del app


def test_all_pages_fit_default_and_compact_window_widths(monkeypatch):
    from wifisec.core import scanner
    from wifisec.services import settings
    from wifisec.ui import main_window

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(scanner, "get_wifi_interfaces", lambda: [])
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": ""},
    )
    window = main_window.MainWindow(smoke_test=True)
    window.resize(1100, 700)
    window.show()
    app.processEvents()

    assert window.width() == 1100
    assert all(
        page.minimumSizeHint().width() <= window.stack.width()
        for page in window.pages
    )

    window.resize(960, 700)
    app.processEvents()
    assert window.sidebar.width() == 80
    assert all(
        page.minimumSizeHint().width() <= window.stack.width()
        for page in window.pages
    )

    window.close()
    del app


def test_dashboard_health_check_uses_preferred_interface_and_renders_snapshot(
    monkeypatch,
):
    from wifisec.services import settings
    from wifisec.ui.pages import dashboard

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(
        dashboard, "get_wifi_interfaces", lambda: ["wlan0", "wlan1"]
    )
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": "wlan1"},
    )
    monkeypatch.setattr(dashboard, "tool_report", lambda _tools: {})
    monkeypatch.setattr(dashboard, "privilege_warning", lambda: "")
    monkeypatch.setattr(dashboard, "is_admin", lambda: False)
    monkeypatch.setattr(dashboard, "elevation_supported", lambda: False)

    snapshot = {
        "connection": "Connected",
        "link_details": "-51 dBm / 5 GHz / channel 36",
        "nearby_count": 4,
        "open_count": 1,
        "legacy_count": 0,
        "gateway": "Reachable",
        "dns": "example.com resolved",
        "channel_advice": "Review observed channel counts.",
        "recommendations": ["Only review networks you administer."],
    }

    class FakeSignal:
        def connect(self, callback):
            self.callback = callback

        def emit(self, *args):
            self.callback(*args)

    class FakeWorker:
        interface = None

        def __init__(self, interface):
            self.interface = interface
            self.finished_ok = FakeSignal()
            self.failed = FakeSignal()
            self.finished = FakeSignal()
            FakeWorker.interface = interface

        def start(self):
            self.finished_ok.emit(snapshot)
            self.finished.emit()

        def isRunning(self):
            return False

    monkeypatch.setattr(dashboard, "HealthCheckWorker", FakeWorker)
    page = dashboard.DashboardPage()

    page.health_check_button.click()

    assert FakeWorker.interface == "wlan1"
    assert page.health_check_status.text() == "Snapshot complete"
    assert page.health_metrics["connection"][0].text() == "Connected"
    assert page.health_metrics["nearby"][0].text() == "4"
    assert page.health_metrics["security"][0].text() == "1 open / 0 legacy"
    assert "only review networks you administer" in page.health_advice.text().lower()

    page.close()
    del app


def test_startup_update_failure_is_non_modal(monkeypatch):
    from wifisec.core import scanner
    from wifisec.services import settings
    from wifisec.ui import main_window

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(scanner, "get_wifi_interfaces", lambda: [])
    monkeypatch.setattr(
        settings,
        "load_settings",
        lambda: {**settings.DEFAULTS, "default_interface": ""},
    )
    monkeypatch.setattr(main_window.MainWindow, "_start_update_check", lambda _self: None)
    monkeypatch.setattr(main_window.QTimer, "singleShot", lambda *_args: None)

    window = main_window.MainWindow()
    messages = []

    class StatusBar:
        def showMessage(self, message, timeout):
            messages.append((message, timeout))

    status_bar = StatusBar()
    monkeypatch.setattr(main_window.MainWindow, "statusBar", lambda _self: status_bar)

    def unexpected_warning(*_args):
        raise AssertionError("Startup update failures must not open a modal dialog")

    monkeypatch.setattr(main_window.QMessageBox, "warning", unexpected_warning)
    window._on_startup_update("failed: GitHub API rate limit exceeded")

    assert messages == [(
        "Automatic update check failed; retry in Settings: GitHub API rate limit exceeded",
        15000,
    )]

    window.close()
    del app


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
    capabilities = AdapterCapabilitiesPage()

    assert channel.analyze_button.text() == "Scan and analyze"
    assert inventory.refresh_button.text() == "Read local device cache"
    assert throughput.address_edit.placeholderText() == "e.g. 192.168.0.25"
    assert throughput.duration_box.maximum() == 30
    assert throughput.server_button.text() == "Start local test server"
    assert throughput.token_edit.placeholderText() == "Enter the key shown by the peer server"
    assert signal.interface_box.currentText() == "wlan0"
    assert signal.duration_box.maximum() == 300
    assert capabilities.interface_box.currentText() == "wlan0"
    capabilities.show_results({
        "interface": "wlan0",
        "driver": "iwlwifi",
        "standards": ["802.11ax"],
        "bands": ["2.4 GHz", "5 GHz"],
    })
    assert capabilities.table.item(0, 1).text() == "wlan0"
    assert capabilities.table.item(1, 1).text() == "iwlwifi"
    assert capabilities.table.item(6, 1).text() == "802.11ax"
    assert capabilities.table.item(8, 1).text() == "Not reported"

    for page in (channel, inventory, throughput, signal, capabilities):
        page.close()
    del app


def test_throughput_server_worker_emits_ready_signal_while_page_owns_it(monkeypatch):
    from wifisec.ui import workers

    app = QApplication.instance() or QApplication([])

    def fake_server(_port, ready_callback, cancel_check):
        ready_callback({"port": 5201, "token": "one-time-key"})
        assert not cancel_check()
        return {"status": "stopped"}

    monkeypatch.setattr(workers, "run_local_throughput_server", fake_server)
    page = ThroughputPage()
    page.start_server()
    worker = page.server_worker

    assert worker.parent() is page
    assert worker.wait(2000)
    app.processEvents()
    assert page.token_edit.text() == "one-time-key"
    assert page.server_status.text() == "The local test server stopped."

    page.close()
    del page, app
