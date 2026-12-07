import json

import pytest

from wifisec.core import diagnostics

WINDOWS_INTERFACES = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Home Network
    BSSID                  : 00:11:22:33:44:55
    Radio type             : 802.11ax
    Channel                : 36
    Signal                 : 82%
    Receive rate (Mbps)    : 780
    Transmit rate (Mbps)   : 650
"""


def test_parse_windows_wireless_selects_requested_interface():
    parsed = diagnostics.parse_windows_wireless(WINDOWS_INTERFACES, "Wi-Fi")

    assert parsed == {
        "interface": "Wi-Fi",
        "connection": "connected",
        "ssid": "Home Network",
        "bssid": "00:11:22:33:44:55",
        "radio": "802.11ax",
        "channel": "36",
        "signal": "82%",
        "receive_rate": "780",
        "transmit_rate": "650",
    }


def test_parse_linux_wireless_extracts_link_and_band_details():
    output = """Connected to 00:11:22:33:44:55 (on wlan0)
        SSID: Home Network
        freq: 5180
        signal: -48 dBm
        rx bitrate: 600.0 MBit/s
        tx bitrate: 540.0 MBit/s
"""

    parsed = diagnostics.parse_linux_wireless(output)

    assert parsed["connection"] == "Connected"
    assert parsed["ssid"] == "Home Network"
    assert parsed["bssid"] == "00:11:22:33:44:55"
    assert parsed["band"] == "5 GHz"
    assert parsed["signal"] == "-48"
    assert parsed["receive_rate"] == "600.0 MBit/s"
    assert diagnostics.parse_linux_wireless("Not connected.") == {
        "connection": "Not connected",
    }


def test_windows_diagnostics_report_local_gateway_and_dns_checks(monkeypatch):
    monkeypatch.setattr(diagnostics, "IS_WINDOWS", True)
    calls = []

    def fake_run(command, timeout=5):
        calls.append(command)
        if command[0] == "netsh":
            return WINDOWS_INTERFACES
        if command[0] == "powershell.exe":
            return json.dumps([{
                "InterfaceAlias": "Wi-Fi",
                "Gateway": "192.168.1.1",
                "Dns": "192.168.1.1,1.1.1.1",
            }])
        if command[0] == "ping":
            assert command[-1] == "192.168.1.1"
            return "Reply from gateway"
        if command[0] == "nslookup":
            assert command[-1] == diagnostics.DNS_TEST_NAME
            return "Name: example.com\nAddresses: 93.184.216.34"
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(diagnostics, "_run", fake_run)

    result = diagnostics.run_connection_diagnostics("Wi-Fi")

    assert result["wireless"]["ssid"] == "Home Network"
    assert result["gateway"] == "192.168.1.1"
    assert result["gateway_check"] == "Reachable"
    assert result["dns_servers"] == ["192.168.1.1", "1.1.1.1"]
    assert result["dns_check"] == "example.com resolved"
    assert result["issues"] == []
    assert len(calls) == 4


def test_invalid_gateway_is_never_passed_to_ping(monkeypatch):
    monkeypatch.setattr(diagnostics, "IS_WINDOWS", True)
    calls = []

    def fake_run(command, timeout=5):
        calls.append(command)
        if command[0] == "netsh":
            return WINDOWS_INTERFACES
        if command[0] == "powershell.exe":
            return json.dumps([{
                "InterfaceAlias": "Wi-Fi",
                "Gateway": "bad-address",
                "Dns": "",
            }])
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(diagnostics, "_run", fake_run)

    result = diagnostics.run_connection_diagnostics("Wi-Fi")

    assert result["gateway_check"] == "Unavailable (invalid gateway address)"
    assert result["dns_check"] == "Not tested (no DNS servers reported)"
    assert all(call[0] != "ping" for call in calls)


def test_connection_diagnostics_require_an_interface():
    with pytest.raises(diagnostics.DiagnosticsError, match="Select a Wi-Fi interface"):
        diagnostics.run_connection_diagnostics("")
