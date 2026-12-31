"""Evil-Twin Detector: scoring, baseline memory, cooldown, privacy."""
from wifisec.core import evil_twin as core
from wifisec.core.demo_data import DEMO_NETWORKS, DEMO_TWIN_BASELINE
from wifisec.services import evil_twin as service
from wifisec.services.security_passport import build_security_passport

BASELINE = {
    "HomeNet": {
        "3C:15:C2:10:20:30": {
            "encryption": "WPA3", "channels": ["36"], "max_quality": 70,
            "trusted": True,
        },
    },
}


def _net(essid, bssid, encryption="WPA3", channel="36", quality=70):
    return {"ESSID": essid, "BSSID": bssid, "Encryption": encryption,
            "Channel": channel, "Quality(%)": quality}


def _finding(findings, bssid):
    return next(f for f in findings if f["bssid"] == bssid)


def test_mesh_extender_is_watch_not_alarm():
    findings = core.assess_networks(
        [_net("HomeNet", "3C:15:C2:10:20:30"),
         _net("HomeNet", "3C:15:C2:10:20:31", quality=65)],
        BASELINE)
    mesh = _finding(findings, "3C:15:C2:10:20:31")
    assert mesh["verdict"] == core.WATCH
    assert any("mesh" in reason for reason in mesh["reasons"])
    assert _finding(findings, "3C:15:C2:10:20:30")["verdict"] == core.CLEAR


def test_open_twin_of_wpa3_is_likely_twin():
    findings = core.assess_networks(
        [_net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN",
              quality=98)],
        BASELINE)
    twin = findings[0]
    assert twin["verdict"] == core.LIKELY_TWIN
    text = " ".join(twin["reasons"])
    assert "open" in text and "WPA3" in text
    assert "vendor differs" in text


def test_first_seen_network_is_clear():
    findings = core.assess_networks(
        [_net("CoffeeShop", "AA:BB:CC:DD:EE:02", encryption="OPEN")],
        BASELINE)
    assert findings[0]["verdict"] == core.CLEAR
    assert "no known access point" in findings[0]["reasons"][0]


def test_duplicate_bssid_on_two_channels_is_likely_twin():
    findings = core.assess_networks(
        [_net("HomeNet", "3C:15:C2:10:20:30", channel="36"),
         _net("HomeNet", "3C:15:C2:10:20:30", channel="6")],
        BASELINE)
    assert all(f["verdict"] == core.LIKELY_TWIN for f in findings)


def test_demo_scan_shows_likely_twin_and_clear_real_ap():
    findings = core.assess_networks(DEMO_NETWORKS, DEMO_TWIN_BASELINE)
    assert _finding(findings, "AA:BB:CC:DD:EE:01")["verdict"] == (
        core.LIKELY_TWIN)
    assert _finding(findings, "3C:15:C2:10:20:30")["verdict"] == core.CLEAR


def test_anonymised_format_has_no_identifiers():
    findings = core.assess_networks(
        [_net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN")], BASELINE)
    text = core.format_finding(findings[0], anonymize=True)
    assert "HomeNet" not in text
    assert "AA:BB:CC:DD:EE:01" not in text
    assert "3C:15:C2" not in text


def test_baseline_seeds_from_connected_and_persists(tmp_path):
    path = str(tmp_path / "baseline.json")
    connected = {"ssid": "HomeNet", "bssid": "3c:15:c2:10:20:30",
                 "channel": "36"}
    findings, alerts = service.check_scan(
        [_net("HomeNet", "3C:15:C2:10:20:30"),
         _net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN",
              quality=98)],
        connected=connected, path=path, now=1000)
    assert _finding(findings, "AA:BB:CC:DD:EE:01")["verdict"] == (
        core.LIKELY_TWIN)
    assert len(alerts) == 1 and "HomeNet" in alerts[0]
    state = service.load_baseline(path)
    assert state["networks"]["HomeNet"]["3C:15:C2:10:20:30"]["trusted"]


def test_alert_cooldown_suppresses_repeat(tmp_path):
    path = str(tmp_path / "baseline.json")
    connected = {"ssid": "HomeNet", "bssid": "3C:15:C2:10:20:30"}
    scan = [_net("HomeNet", "3C:15:C2:10:20:30"),
            _net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN",
                 quality=98)]
    _f, first = service.check_scan(
        scan, connected=connected, path=path, now=1000)
    _f, second = service.check_scan(scan, path=path, now=1100)
    _f, third = service.check_scan(
        scan, path=path, now=1000 + service.ALERT_COOLDOWN_SECONDS + 1)
    assert len(first) == 1
    assert second == []
    assert len(third) == 1


def test_watch_ap_promoted_after_calm_sightings_twin_never(tmp_path):
    path = str(tmp_path / "baseline.json")
    connected = {"ssid": "HomeNet", "bssid": "3C:15:C2:10:20:30"}
    mesh = _net("HomeNet", "3C:15:C2:10:20:31", quality=65)
    twin = _net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN",
                quality=98)
    for index in range(service.PROMOTE_AFTER_SIGHTINGS):
        service.check_scan(
            [_net("HomeNet", "3C:15:C2:10:20:30"), mesh, twin],
            connected=connected, path=path, now=1000 + index * 7200)
    known = service.load_baseline(path)["networks"]["HomeNet"]
    assert "3C:15:C2:10:20:31" in known
    assert "AA:BB:CC:DD:EE:01" not in known


def test_anonymised_passport_leaks_no_twin_identifiers():
    history = [
        {"timestamp": "2026-12-31T10:00:00", "networks": [
            _net("HomeNet", "3C:15:C2:10:20:30")]},
        {"timestamp": "2026-12-31T11:00:00", "networks": [
            _net("HomeNet", "3C:15:C2:10:20:30"),
            _net("HomeNet", "AA:BB:CC:DD:EE:01", encryption="OPEN",
                 quality=98)]},
    ]
    report = build_security_passport(history, anonymize=True)
    assert "HomeNet" not in report
    assert "AA:BB:CC:DD:EE:01" not in report
    assert "3C:15:C2:10:20:30" not in report
    assert "evil twin" in report.lower()
