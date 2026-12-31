import json

import pytest

from wifisec.services import scan_history
from wifisec.ui.pages.journal_page import _signal_sparkline


def _network(bssid=None, ssid="Test", encryption="WPA2", channel="6", **extra):
    return {
        "ESSID": ssid,
        "BSSID": bssid or "",
        "Encryption": encryption,
        "Channel": channel,
        "Quality(%)": 75,
        "Security Level": "MODERATE (WPA2)",
        **extra,
    }


def test_record_scan_persists_local_snapshot_with_supported_fields(tmp_path, monkeypatch):
    history_file = tmp_path / "nested" / "scan_history.json"
    monkeypatch.setattr(scan_history, "HISTORY_FILE", str(history_file))

    snapshot = scan_history.record_scan([_network("00:11:22:33:44:55", extra="omit")])

    assert snapshot["timestamp"]
    assert scan_history.load_history() == [snapshot]
    assert set(snapshot["networks"][0]) == set(scan_history.NETWORK_FIELDS)


def test_record_scan_keeps_only_the_most_recent_snapshots(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_history, "HISTORY_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(scan_history, "MAX_SNAPSHOTS", 2)

    scan_history.record_scan([_network("00:00:00:00:00:01")])
    scan_history.record_scan([_network("00:00:00:00:00:02")])
    scan_history.record_scan([_network("00:00:00:00:00:03")])

    history = scan_history.load_history()
    assert len(history) == 2
    assert [entry["networks"][0]["BSSID"] for entry in history] == [
        "00:00:00:00:00:02",
        "00:00:00:00:00:03",
    ]


def test_compare_snapshots_reports_bssid_changes_and_omits_untracked_networks():
    previous = {
        "networks": [
            _network("00:11:22:33:44:55", encryption="WPA3", channel="6"),
            _network("00:11:22:33:44:66", ssid="Old", encryption="WEP"),
            _network(),
        ],
    }
    current = {
        "networks": [
            _network("00:11:22:33:44:55", encryption="OPEN", channel="11"),
            _network("AA:BB:CC:DD:EE:FF", ssid="New", encryption="WPA2"),
            _network(),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    assert {event["kind"] for event in result["events"]} == {
        "new",
        "not_seen",
        "security_downgrade",
        "channel_change",
    }
    assert result["untracked"] == 2
    assert result["inconclusive"] is False


def test_compare_snapshots_tracks_same_ssid_access_points_by_bssid():
    previous = {
        "networks": [
            _network("00:11:22:33:44:55", ssid="Mesh", encryption="WPA2"),
            _network("00:11:22:33:44:66", ssid="Mesh", encryption="WPA3"),
        ],
    }
    current = {
        "networks": [
            _network("00:11:22:33:44:55", ssid="Mesh", encryption="WPA2"),
            _network("00:11:22:33:44:77", ssid="Mesh", encryption="WPA2"),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    assert {
        (event["kind"], event["network"]["BSSID"])
        for event in result["events"]
    } == {
        ("evil_twin_watch", "00:11:22:33:44:77"),
        ("not_seen", "00:11:22:33:44:66"),
    }


def test_signal_history_groups_quality_samples_by_bssid_and_preserves_gaps():
    history = [
        {
            "networks": [
                _network("00:11:22:33:44:55", ssid="Mesh", **{"Quality(%)": 40}),
                _network("00:11:22:33:44:66", ssid="Mesh", **{"Quality(%)": 70}),
            ],
        },
        {
            "networks": [
                _network("00:11:22:33:44:55", ssid="Mesh", **{"Quality(%)": 120}),
            ],
        },
    ]

    result = scan_history.signal_history(history)
    samples = {
        entry["network"]["BSSID"]: entry["qualities"]
        for entry in result
    }

    assert samples == {
        "00:11:22:33:44:55": [40, 100],
        "00:11:22:33:44:66": [70, None],
    }


def test_signal_sparkline_shows_strength_and_missing_samples():
    assert _signal_sparkline([0, 50, 100, None]) == "▁▅█-"


def test_missing_encryption_data_is_not_assumed_to_be_an_open_network():
    previous = {"networks": [_network("00:11:22:33:44:55", encryption="WPA2")]}
    current = {
        "networks": [
            _network("00:11:22:33:44:55", encryption=""),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    assert [event["kind"] for event in result["events"]] == ["security_change"]


def test_transition_mode_is_ranked_at_wpa2_level():
    previous = {"networks": [_network("00:11:22:33:44:55", encryption="WPA2")]}
    current = {
        "networks": [
            _network("00:11:22:33:44:55", encryption="WPA2/WPA3 Transition"),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    assert [event["kind"] for event in result["events"]] == ["security_change"]


@pytest.mark.parametrize(
    ("previous_networks", "current_networks"),
    [([], [_network("00:11:22:33:44:55")]), ([_network()], [])],
)
def test_compare_snapshots_marks_empty_scans_inconclusive(
    previous_networks, current_networks
):
    result = scan_history.compare_snapshots(
        {"networks": previous_networks},
        {"networks": current_networks},
    )

    assert result["inconclusive"] is True
    assert result["events"] == []


def test_load_history_surfaces_corrupt_json(tmp_path, monkeypatch):
    history_file = tmp_path / "history.json"
    history_file.write_text("{invalid", encoding="utf-8")
    monkeypatch.setattr(scan_history, "HISTORY_FILE", str(history_file))

    with pytest.raises(scan_history.ScanHistoryError, match="Could not read"):
        scan_history.load_history()


def test_clear_history_removes_local_snapshots(tmp_path, monkeypatch):
    history_file = tmp_path / "history.json"
    history_file.write_text(json.dumps([]), encoding="utf-8")
    monkeypatch.setattr(scan_history, "HISTORY_FILE", str(history_file))

    scan_history.clear_history()

    assert scan_history.load_history() == []


def test_compare_snapshots_flags_possible_rogue_ap():
    previous = {
        "networks": [
            _network("00:11:22:33:44:55", ssid="HomeNet", encryption="WPA3"),
        ],
    }
    current = {
        "networks": [
            _network("00:11:22:33:44:55", ssid="HomeNet", encryption="WPA3"),
            _network("AA:BB:CC:DD:EE:FF", ssid="HomeNet", encryption="OPEN"),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    rogue = [e for e in result["events"] if e["kind"] == "possible_rogue_ap"]
    assert len(rogue) == 1
    assert rogue[0]["network"]["BSSID"] == "AA:BB:CC:DD:EE:FF"
    # Details carry reasons, not identifiers, so anonymised exports
    # built from them cannot leak network names or BSSIDs.
    assert "00:11:22:33:44:55" not in rogue[0]["details"]
    assert "Likely evil twin" in rogue[0]["details"]
    assert "open security" in rogue[0]["details"]


def test_compare_snapshots_new_ssid_is_not_a_rogue_ap():
    previous = {"networks": [_network("00:11:22:33:44:55", ssid="HomeNet")]}
    current = {
        "networks": [
            _network("00:11:22:33:44:55", ssid="HomeNet"),
            _network("AA:BB:CC:DD:EE:FF", ssid="CoffeeShop"),
        ],
    }

    result = scan_history.compare_snapshots(previous, current)

    assert [e["kind"] for e in result["events"]] == ["new"]
