"""WPS flagging: parsers, health/passport deductions, fix-it, demo, UI."""
from wifisec.core import scanner
from wifisec.core.demo_data import DEMO_NETWORKS
from wifisec.core.scanner import (
    _parse_iwlist_cell,
    _parse_netsh_output,
    _parse_nmcli_output,
    wps_label,
    wps_state,
)
from wifisec.services import fix_it_guide, security_passport, wifi_health


def test_netsh_wps_on_off_and_absent():
    output = """
    SSID 1 : Home
        Authentication : WPA2-Personal
        Encryption : CCMP
        BSSID 1 : 00:11:22:33:44:55
            Signal : 80%
            Channel : 6
            WPS : Enabled
    SSID 2 : Office
        Authentication : WPA3-Personal
        Encryption : CCMP
        BSSID 1 : 00:11:22:33:44:66
            Signal : 70%
            Channel : 36
            WPS : Disabled
    SSID 3 : Cafe
        Authentication : Open
        Encryption : None
        BSSID 1 : 00:11:22:33:44:77
            Signal : 50%
            Channel : 1
    """
    networks = _parse_netsh_output(output)
    assert [net["WPS"] for net in networks] == [True, False, None]


def test_iwlist_wps_ie_present_absent_and_no_ie():
    base = """
              Channel:6
              Frequency:2.437 GHz (Channel 6)
              Quality=42/70  Signal level=-68 dBm
              Encryption key:on
              ESSID:"Test"
    """
    on = _parse_iwlist_cell(base + "              IE: Unknown: 0050F204104A000110\n")
    off = _parse_iwlist_cell(base + "              IE: IEEE 802.11i/WPA2 Version 1\n")
    unknown = _parse_iwlist_cell(base)
    assert on["WPS"] is True
    assert off["WPS"] is False
    assert unknown["WPS"] is None


def test_nmcli_parser_wps_unknown_never_guessed():
    output = (
        r"00\:11\:22\:33\:44\:55:Home:6:80:WPA2" "\n"
        r"00\:11\:22\:33\:44\:66:Cafe:1:50:--" "\n"
    )
    networks = _parse_nmcli_output(output)
    assert networks[0]["BSSID"] == "00:11:22:33:44:55"
    assert networks[0]["Encryption"] == "WPA2"
    assert networks[1]["Encryption"] == "OPEN"
    assert all(net["WPS"] is None for net in networks)


def test_wps_state_normalisation():
    assert wps_state({"WPS": True}) is True
    assert wps_state({"WPS": "On"}) is True
    assert wps_state({"WPS": False}) is False
    assert wps_state({"WPS": "disabled"}) is False
    assert wps_state({}) is None
    assert wps_label({"WPS": True}) == "On"
    assert wps_label({}) == "Unknown"


def _net(essid, bssid, wps, encryption="WPA2"):
    return {"ESSID": essid, "BSSID": bssid, "Channel": "6",
            "Encryption": encryption, "Quality(%)": 80, "WPS": wps}


def test_health_report_wps_counts_and_own_network_headline():
    networks = [_net("Home", "00:11:22:33:44:55", True),
                _net("Neighbour", "00:11:22:33:44:66", None)]
    report = wifi_health.build_wifi_health_report(
        networks,
        diagnostics_result={"wireless": {
            "connection": "Connected", "bssid": "00:11:22:33:44:55",
            "ssid": "Home", "signal": "-50 dBm"}},
    )
    assert "WPS: on for 1, off for 0, unknown for 1" in report
    assert "HEADLINE" in report and "connected network has WPS on" in report
    assert "Home" not in report  # identifiers still omitted


def test_health_no_headline_when_wps_unknown_on_own_network():
    report = wifi_health.build_wifi_health_report(
        [_net("Home", "00:11:22:33:44:55", None)],
        diagnostics_result={"wireless": {
            "connection": "Connected", "bssid": "00:11:22:33:44:55"}},
    )
    assert "HEADLINE" not in report
    assert "WPS: on for 0, off for 0, unknown for 1" in report


def test_passport_deducts_only_for_confirmed_wps():
    def passport(wps):
        history = [{"timestamp": "2026-12-31", "networks": [
            _net("Home", "00:11:22:33:44:55", wps, encryption="WPA3")]}]
        return security_passport.build_security_passport(history)

    assert "(85/100)" in passport(True)       # 100 - 15 WPS deduction
    assert "(100/100)" in passport(False)
    assert "(100/100)" in passport(None)      # unknown never deducted
    assert "WPS observed on: 1" in passport(True)


def test_fix_it_guide_wps_on_gets_disable_steps():
    guide = fix_it_guide.build_fix_it_guide(
        {"Encryption": "WPA2", "WPS": True})
    text = " ".join(guide["steps"])
    assert "WPS is on" in guide["summary"]
    assert "PIN" in text and "admin" in text
    unknown = fix_it_guide.build_fix_it_guide({"Encryption": "WPA2"})
    assert any("could not tell" in step for step in unknown["steps"])


def test_demo_networks_show_wps_states():
    states = {net["ESSID"]: net["WPS"] for net in DEMO_NETWORKS}
    assert True in states.values()
    assert False in states.values()
    assert None in states.values()


def test_scanner_report_includes_wps_column_and_recommendation():
    report = scanner.generate_report([_net("Home", "00:11:22:33:44:55", True)])
    assert report[0][-1] == "On"
    counts = scanner._report_summary(report)
    assert counts["WPS on"] == 1
    assert any("WPS" in item for item in scanner._report_recommendations(counts))


def test_scanner_page_has_wps_column(qapp):
    if qapp is None:
        return
    from wifisec.ui.pages.scanner_page import COLUMNS, ScannerPage

    assert "WPS" in COLUMNS
    page = ScannerPage()
    page.populate([dict(net) for net in DEMO_NETWORKS], record=False)
    wps_col = COLUMNS.index("WPS")
    values = [page.table.item(row, wps_col).text()
              for row in range(page.table.rowCount())]
    assert any("WPS ON" in value for value in values)
    assert any("Unknown" in value for value in values)
    page.close()
    page.deleteLater()
