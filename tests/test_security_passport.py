from pathlib import Path

import pytest

from wifisec.services import security_passport
from wifisec.services.security_passport import build_security_passport


def _network(bssid, ssid, encryption, channel="6"):
    return {
        "ESSID": ssid,
        "BSSID": bssid,
        "Encryption": encryption,
        "Channel": channel,
    }


def test_passport_scores_known_modes_and_anonymizes_identifiers_by_default():
    history = [{
        "timestamp": "2026-12-06T12:00:00+03:00",
        "networks": [
            _network("00:11:22:33:44:55", "Home Secret", "WPA3"),
            _network("AA:BB:CC:DD:EE:FF", "Cafe Secret", "OPEN"),
            _network("11:22:33:44:55:66", "Unknown Secret", "UNKNOWN"),
        ],
    }]

    report = build_security_passport(history)

    assert "Grade D (50/100)" in report
    assert "Scoring coverage: 2 of 3 network(s)" in report
    assert "HIGH PRIORITY" in report
    assert "VERIFY" in report
    assert "Network 1" in report
    for identifier in (
        "Home Secret",
        "Cafe Secret",
        "Unknown Secret",
        "00:11:22:33:44:55",
        "AA:BB:CC:DD:EE:FF",
    ):
        assert identifier not in report


def test_passport_scores_transition_mode_conservatively_as_wpa2():
    history = [{
        "timestamp": "2026-12-06T12:00:00+03:00",
        "networks": [
            _network(
                "00:11:22:33:44:55",
                "Transition Network",
                "WPA2/WPA3 Transition",
            ),
        ],
    }]

    report = build_security_passport(history)

    assert "Grade B (80/100)" in report
    assert "WPA3 Transition: 1" in report
    assert "scored at WPA2 level" in report
    assert "which protocol clients negotiate" in report


def test_passport_includes_changes_and_can_include_identifiers():
    history = [
        {
            "timestamp": "2026-12-05T12:00:00+03:00",
            "networks": [
                _network("00:11:22:33:44:55", "Home Network", "WPA3"),
            ],
        },
        {
            "timestamp": "2026-12-06T12:00:00+03:00",
            "networks": [
                _network("00:11:22:33:44:55", "Home Network", "OPEN", "11"),
            ],
        },
    ]

    anonymized = build_security_passport(history)
    identified = build_security_passport(history, anonymize=False)

    assert "security downgrade" in anonymized
    assert "WPA3 -> OPEN" in anonymized
    assert "Home Network" not in anonymized
    assert "00:11:22:33:44:55" not in anonymized
    assert "Home Network" in identified
    assert "00:11:22:33:44:55" in identified


def test_passport_does_not_score_empty_or_unknown_only_scans():
    empty_report = build_security_passport([{"timestamp": "now", "networks": []}])
    unknown_report = build_security_passport([{
        "timestamp": "now",
        "networks": [_network("00:11:22:33:44:55", "Unknown", "UNKNOWN")],
    }])

    assert "INCONCLUSIVE" in empty_report
    assert "no score was assigned" in empty_report
    assert "NOT RATED" in unknown_report
    assert "No recognized security modes" in unknown_report


def test_passport_without_history_explains_how_to_start():
    assert "Run a scan before creating a passport" in build_security_passport([])


def test_clean_passport_export_never_contains_raw_network_identifiers(
    tmp_path, monkeypatch,
):
    monkeypatch.setattr(security_passport, "REPORTS_DIR", str(tmp_path))
    history = [
        {
            "timestamp": "2026-12-05T12:00:00+03:00",
            "networks": [
                _network("02:44:55:66:77:88", "Previous Private SSID", "WPA3"),
                _network("02:44:55:66:77:99", "Shared Mesh SSID", "WPA2"),
            ],
        },
        {
            "timestamp": "2026-12-06T12:00:00+03:00",
            "networks": [
                _network("02:44:55:66:77:99", "Shared Mesh SSID", "OPEN"),
                _network("02:44:55:66:77:AA", "New Private SSID", "WPA2"),
            ],
        },
    ]
    identifiers = (
        "Previous Private SSID",
        "Shared Mesh SSID",
        "New Private SSID",
        "02:44:55:66:77:88",
        "02:44:55:66:77:99",
        "02:44:55:66:77:AA",
    )

    path = security_passport.save_clean_security_passport(history)

    report = Path(path).read_text(encoding="utf-8")
    assert str(tmp_path) in path
    assert "Network 1" in report
    for identifier in identifiers:
        assert identifier not in report


def test_clean_passport_requires_a_scan():
    with pytest.raises(ValueError, match="A scan is required"):
        security_passport.save_clean_security_passport([])
