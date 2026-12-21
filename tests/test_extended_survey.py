"""Extended Survey aggregation and cancellable collection."""
from wifisec.services import wifi_health


def _net(bssid, channel, encryption="WPA2", frequency="2.437 GHz"):
    return {"ESSID": "Private", "BSSID": bssid, "Channel": str(channel),
            "Encryption": encryption, "Frequency": frequency,
            "Quality(%)": 70}


def test_aggregate_tracks_congestion_roaming_security_and_gateway():
    samples = [
        {"offset_seconds": 0,
         "networks": [_net("AA:01", 6), _net("AA:02", 6)],
         "link": {"bssid": "AA:01", "signal": "-50 dBm"},
         "gateway_check": "Reachable"},
        {"offset_seconds": 30,
         "networks": [_net("AA:01", 6, "WPA3"), _net("AA:03", 11)],
         "link": {"bssid": "AA:03", "signal": "-70 dBm"},
         "gateway_check": "Unreachable or unavailable"},
    ]
    result = wifi_health.aggregate_extended_survey(samples)
    assert result["duration_seconds"] == 30
    assert result["scan_count"] == 2
    assert result["unique_access_points"] == 3
    assert result["bands"]["2.4 GHz"]["peak_networks"] == 2
    assert result["busiest_channels"][0]["channel"] == 6
    assert result["security_changes"] == 1
    assert result["roaming_events"] == 1
    assert result["link_signal"]["average"] == -60.0
    assert result["link_signal"]["spread"] == 20.0
    assert result["gateway"] == {"tested": 2, "reachable": 1}


def test_extended_report_states_measured_and_limits_without_identifiers():
    extended = wifi_health.aggregate_extended_survey([
        {"offset_seconds": 0, "networks": [_net("AA:01", 6)],
         "link": {"bssid": "AA:01", "signal": "-50 dBm"},
         "gateway_check": "Reachable"},
    ], duration_seconds=60)
    report = wifi_health.build_wifi_health_report(
        [_net("AA:01", 6)], extended=extended)
    assert "EXTENDED SURVEY" in report
    assert "Measured over 60 seconds across 1 scans" in report
    assert "spectrum-analyser hardware" in report
    assert "signing in to the router" in report
    assert "Private" not in report and "AA:01" not in report
    assert "not a full" not in report


def test_collect_extended_survey_is_cancellable():
    scans = []

    def scan():
        scans.append(1)
        return [_net("AA:01", 6)]

    aggregate, networks = wifi_health.collect_extended_survey(
        "Wi-Fi", duration_seconds=60, interval_seconds=10,
        cancel_check=lambda: len(scans) >= 2,
        scan_fn=scan, sleep_fn=lambda _seconds: None)
    assert aggregate["scan_count"] == 2
    assert networks
