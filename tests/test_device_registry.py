"""Device labels, trust marks, and sighting history persistence."""
from wifisec.services import device_registry as registry


def _row(mac="AA:BB:CC:DD:EE:01", ip="192.168.1.20", vendor="Acme"):
    return {"mac": mac, "ip": ip, "vendor": vendor,
            "interface": "Wi-Fi", "state": "Reachable"}


def test_record_label_trust_and_history(tmp_path):
    path = str(tmp_path / "registry.json")
    first = registry.record_observations(
        [_row()], path=path, now="2026-12-21T09:00:00+00:00")
    assert first[0]["first_seen"] == "2026-12-21T09:00:00+00:00"
    assert first[0]["trusted"] is None

    registry.set_label("aa-bb-cc-dd-ee-01", "Trixie's phone", path=path)
    registry.set_trusted("AA:BB:CC:DD:EE:01", True, path=path)

    second = registry.record_observations(
        [_row(ip="192.168.1.55")], path=path, now="2026-12-21T10:00:00+00:00")
    assert second[0]["label"] == "Trixie's phone"
    assert second[0]["trusted"] is True
    assert second[0]["ips"] == ["192.168.1.20", "192.168.1.55"]
    kinds = [event["kind"] for event in second[0]["events"]]
    assert "first_seen" in kinds and "ip_changed" in kinds


def test_absent_device_marked_offline_but_remembered(tmp_path):
    path = str(tmp_path / "registry.json")
    registry.record_observations([_row()], path=path,
                                 now="2026-12-21T09:00:00+00:00")
    assert registry.record_observations(
        [], path=path, now="2026-12-21T11:00:00+00:00") == []
    tracked = registry.tracked_devices(path=path)
    assert len(tracked) == 1
    assert tracked[0]["online"] is False
    assert tracked[0]["state"] == "Offline"
    assert tracked[-1]["events"][-1]["kind"] == "offline"

    back = registry.record_observations(
        [_row()], path=path, now="2026-12-21T12:00:00+00:00")
    assert back[0]["online"] is True
    assert back[0]["events"][-1]["kind"] == "online"


def test_corrupt_registry_recovers_empty(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text("not json", encoding="utf-8")
    assert registry.load_registry(str(path)) == {}
