import subprocess

from wifisec.core import scanner
from wifisec.core.scanner import (
    _detect_encryption,
    _parse_iwlist_cell,
    _parse_netsh_output,
    analyze_signal,
    filter_networks,
)


def test_parse_netsh_output_extracts_network_details():
    output = """
    SSID 1 : Test Network
        Authentication : WPA2-Personal
        Encryption : CCMP
        BSSID 1 : 00:11:22:33:44:55
            Signal : 75%
            Channel : 6
    """

    networks = _parse_netsh_output(output)

    assert networks == [{
        "ESSID": "Test Network",
        "BSSID": "00:11:22:33:44:55",
        "Channel": "6",
        "Authentication": "WPA2-Personal",
        "Encryption": "WPA2",
        "Signal": "75%",
        "Quality(%)": 75,
        "WPS": None,
    }]


def test_parse_netsh_output_accepts_french_field_labels():
    output = """
    SSID 1 : Réseau de test
        Authentification : WPA2-Personal
        Chiffrement : CCMP
        BSSID 1 : 00:11:22:33:44:55
            Signal : 75%
            Canal : 6
    """

    networks = _parse_netsh_output(output)

    assert networks == [{
        "ESSID": "Réseau de test",
        "BSSID": "00:11:22:33:44:55",
        "Channel": "6",
        "Authentication": "WPA2-Personal",
        "Encryption": "WPA2",
        "Signal": "75%",
        "Quality(%)": 75,
        "WPS": None,
    }]


def test_parse_iwlist_cell_extracts_typical_scan_fields():
    cell = """
    Cell 01 - Address: 00:11:22:33:44:55
              Channel:6
              Frequency:2.437 GHz (Channel 6)
              Quality=42/70  Signal level=-68 dBm
              Encryption key:on
              ESSID:"Test Network"
              IE: IEEE 802.11i/WPA2 Version 1
    """

    network = _parse_iwlist_cell(cell)

    assert network == {
        "BSSID": "00:11:22:33:44:55",
        "ESSID": "Test Network",
        "Channel": "6",
        "Frequency": "2.437",
        "Quality(%)": 60,
        "Signal": "60%",
        "Encryption": "WPA2",
        "WPS": False,
    }


def test_text_command_returns_structured_output_with_platform_encoding(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return scanner.subprocess.CompletedProcess(command, 0, stdout="Réseau")

    monkeypatch.setattr(scanner, "IS_WINDOWS", True)
    monkeypatch.setattr(scanner.subprocess, "run", fake_run)

    result = scanner._run_text_command(["netsh", "wlan", "show", "networks"], 8)

    command, options = calls[0]
    assert result.stdout == "Réseau"
    assert result.returncode == 0
    assert command[0] == "netsh"
    assert options["encoding"] == "mbcs"
    assert options["errors"] == "replace"
    assert options["check"] is True
    assert options["timeout"] == 8


def test_timed_out_windows_scan_is_logged_without_output_contents(monkeypatch):
    events = []

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("netsh", 10, output="Private SSID")

    monkeypatch.setattr(scanner, "IS_WINDOWS", True)
    monkeypatch.setattr(scanner, "_run_text_command", timeout)
    monkeypatch.setattr(scanner, "log_event", events.append)

    assert scanner.scan_wifi(timeout=5) == []
    assert any("TimeoutExpired" in event for event in events)
    assert all("Private SSID" not in event for event in events)


def test_encryption_detection_prioritizes_stronger_protocols():
    assert _detect_encryption("WPA3-SAE WPA2") == "WPA2/WPA3 Transition"
    assert _detect_encryption("WPA2-Personal") == "WPA2"
    assert _detect_encryption("ESS encryption key:on") == "WEP"
    assert _detect_encryption("") == "OPEN"


def test_report_distinguishes_wpa2_wpa3_transition_mode():
    report = scanner.generate_report([{"Encryption": "WPA2/WPA3 Transition"}])

    assert "COMPATIBILITY MODE" in report[0][6]
    assert scanner._report_summary(report)["WPA3 transition (compatibility)"] == 1
    assert any(
        "preserves WPA2 compatibility" in message
        for message in scanner._report_recommendations(
            scanner._report_summary(report)
        )
    )


def test_analyze_signal_clamps_percent_and_converts_dbm():
    networks = [
        {"Signal": "120%"},
        {"Signal": "-60 dBm"},
        {"Signal": "not-a-signal"},
    ]

    result = analyze_signal(networks)

    assert [network["Quality(%)"] for network in result] == [100, 80, 0]


def test_filter_networks_applies_security_ssid_and_quality():
    networks = [
        {"ESSID": "Home", "Encryption": "WPA2", "Quality(%)": 80},
        {"ESSID": "Guest", "Encryption": "OPEN", "Quality(%)": 90},
        {"ESSID": "Home-5G", "Encryption": "WPA2", "Quality(%)": 20},
    ]

    result = filter_networks(
        networks,
        security="WPA2",
        ssid="home",
        min_quality=50,
    )

    assert result == [networks[0]]


def test_generate_report_can_anonymize_network_identifiers():
    networks = [{
        "ESSID": "Private Network",
        "BSSID": "00:11:22:33:44:55",
        "Channel": "6",
        "Quality(%)": 80,
        "Encryption": "WPA2",
    }]

    report = scanner.generate_report(networks, anonymize=True)

    assert report[0][1:3] == ["Network 1", "Redacted"]
    assert report[0][5:] == ["WPA2", "MODERATE (WPA2)", "Unknown"]


def test_export_report_txt_includes_summary_guidance_and_anonymized_rows(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(scanner, "REPORTS_DIR", str(tmp_path))
    networks = [
        {
            "ESSID": "Private Network",
            "BSSID": "00:11:22:33:44:55",
            "Channel": "6",
            "Quality(%)": 80,
            "Encryption": "OPEN",
        },
        {
            "ESSID": "Secure Network",
            "BSSID": "AA:BB:CC:DD:EE:FF",
            "Channel": "11",
            "Quality(%)": 90,
            "Encryption": "WPA3",
        },
    ]
    report = scanner.generate_report(networks, anonymize=True)

    path = scanner.export_report_txt(report, "security_report.txt")

    contents = (tmp_path / "security_report.txt").read_text(encoding="utf-8")
    assert path == str(tmp_path / "security_report.txt")
    assert "Open (unsecured): 1" in contents
    assert "WPA3 (secure): 1" in contents
    assert "Open networks provide no Wi-Fi encryption" in contents
    assert "Network 1" in contents
    assert "Redacted" in contents
    assert "Private Network" not in contents
    assert "00:11:22:33:44:55" not in contents
