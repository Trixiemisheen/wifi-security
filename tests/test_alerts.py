"""New-device detection and disconnect-burst alerts."""
from wifisec.services.alerts import DisconnectTracker, check_new_devices


def _row(mac, vendor="Acme"):
    return {"mac": mac, "vendor": vendor, "ip": "192.168.1.10"}


def test_first_run_sets_baseline_without_alerting(tmp_path):
    path = str(tmp_path / "known.json")
    assert check_new_devices([_row("AA:BB:CC:DD:EE:01")], path) == []
    assert check_new_devices([_row("AA:BB:CC:DD:EE:01")], path) == []


def test_new_device_detected_once(tmp_path):
    path = str(tmp_path / "known.json")
    check_new_devices([_row("AA:BB:CC:DD:EE:01")], path)
    new = check_new_devices(
        [_row("AA:BB:CC:DD:EE:01"), _row("aa-bb-cc-dd-ee-02")], path)
    assert [row["mac"] for row in new] == ["aa-bb-cc-dd-ee-02"]
    # Now known: no repeat alert.
    assert check_new_devices([_row("AA:BB:CC:DD:EE:02")], path) == []


def test_disconnect_burst_alerts_at_threshold():
    tracker = DisconnectTracker(threshold=3, window_seconds=600)
    assert tracker.observe(True, now=0) is None
    assert tracker.observe(False, now=10) is None
    assert tracker.observe(True, now=20) is None
    assert tracker.observe(False, now=30) is None
    assert tracker.observe(True, now=40) is None
    alert = tracker.observe(False, now=50)
    assert alert is not None
    assert "deauthentication" in alert


def test_spread_out_disconnects_do_not_alert():
    tracker = DisconnectTracker(threshold=3, window_seconds=600)
    tracker.observe(True, now=0)
    tracker.observe(False, now=10)
    tracker.observe(True, now=1000)
    tracker.observe(False, now=1010)
    tracker.observe(True, now=2000)
    assert tracker.observe(False, now=2010) is None


def test_alert_cooldown():
    tracker = DisconnectTracker(threshold=2, window_seconds=600,
                                cooldown_seconds=1800)
    tracker.observe(True, now=0)
    tracker.observe(False, now=10)
    tracker.observe(True, now=20)
    assert tracker.observe(False, now=30) is not None
    tracker.observe(True, now=40)
    assert tracker.observe(False, now=50) is None  # cooling down
