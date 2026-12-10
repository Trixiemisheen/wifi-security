from wifisec.services import wifi_health


def test_health_report_omits_network_and_local_address_identifiers():
    private_values = (
        "Private Home SSID",
        "00:11:22:33:44:55",
        "192.168.1.1",
        "10.0.0.53",
    )
    report = wifi_health.build_wifi_health_report(
        [
            {
                "ESSID": private_values[0],
                "BSSID": private_values[1],
                "Encryption": "OPEN",
                "Quality(%)": 25,
                "Channel": "6",
                "Frequency": "2.437 GHz",
            },
        ],
        diagnostics_result={
            "wireless": {
                "ssid": private_values[0],
                "bssid": private_values[1],
                "connection": "Connected",
                "signal": "-78 dBm",
                "channel": "6",
            },
            "gateway": private_values[2],
            "gateway_check": f"Unreachable: ping {private_values[2]} failed",
            "dns_servers": [private_values[3]],
            "dns_check": f"Lookup failed at {private_values[3]}",
        },
        capabilities={
            "interface": "Wi-Fi",
            "driver": "Private adapter model",
            "standards": ["802.11ax"],
            "bands": ["2.4 GHz", "5 GHz"],
        },
    )

    assert "Observed access points: 1" in report
    assert "Open: 1" in report
    assert "Gateway check: Unreachable or unavailable" in report
    assert "DNS check: Lookup failed or unavailable" in report
    assert "802.11ax" in report
    for private_value in (*private_values, "Private adapter model"):
        assert private_value not in report


def test_health_report_handles_empty_or_unavailable_data():
    report = wifi_health.build_wifi_health_report([])

    assert "Observed access points: 0" in report
    assert "Signal quality: Not reported" in report
    assert "Adapter capabilities: Not available." in report
    assert "No usable channel data" in report
    assert "scan again within range" in report


def test_collect_health_report_uses_local_sources_and_handles_missing_adapter(
    monkeypatch,
):
    networks = [{"ESSID": "Private", "BSSID": "00:11:22:33:44:55",
                 "Encryption": "WPA2", "Channel": "1", "Quality(%)": 80}]
    monkeypatch.setattr(wifi_health.scanner, "scan_wifi", lambda _interface: networks)
    monkeypatch.setattr(
        wifi_health.diagnostics,
        "run_connection_diagnostics",
        lambda _interface: {
            "wireless": {"connection": "Connected"},
            "gateway_check": "Reachable",
            "dns_check": "example.com resolved",
        },
    )

    def unavailable(_interface):
        raise wifi_health.adapter_capabilities.AdapterCapabilitiesError("No details")

    monkeypatch.setattr(
        wifi_health.adapter_capabilities, "get_adapter_capabilities", unavailable
    )

    report = wifi_health.collect_wifi_health_report("Wi-Fi")

    assert "Observed access points: 1" in report
    assert "Gateway check: Reachable" in report
    assert "Adapter capabilities: Not available (AdapterCapabilitiesError)." in report
    assert "Private" not in report
    assert "00:11:22:33:44:55" not in report
