import json

from wifisec.services import support_bundle


def test_support_bundle_filters_raw_log_data_and_tool_paths(tmp_path, monkeypatch):
    log_path = tmp_path / "wifi_security_tool.log"
    log_path.write_text(
        "[2026-12-10 10:00:00,000] INFO Scan started on interface: PrivateWiFi\n"
        "[2026-12-10 10:00:01,000] INFO Failed to list Wi-Fi interfaces: CalledProcessError\n"
        "[2026-12-10 10:00:02,000] INFO Raw SSID=Secret Network BSSID=00:11:22:33:44:55\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(support_bundle, "LOG_FILE", str(log_path))
    monkeypatch.setattr(
        support_bundle,
        "tool_report",
        lambda _names: {"hashcat": r"C:\private\tools\hashcat.exe"},
    )

    bundle = support_bundle.build_support_bundle()
    serialized = json.dumps(bundle)

    assert bundle["optional_tools_available"] == {"hashcat": True}
    assert len(bundle["sanitized_scanner_failures"]) == 1
    assert bundle["sanitized_scanner_failures"][0]["error_type"] == "CalledProcessError"
    assert "Secret Network" not in serialized
    assert "00:11:22:33:44:55" not in serialized
    assert "PrivateWiFi" not in serialized
    assert r"C:\private\tools" not in serialized


def test_save_support_bundle_writes_json_atomically(tmp_path, monkeypatch):
    monkeypatch.setattr(support_bundle, "LOG_FILE", str(tmp_path / "missing.log"))
    monkeypatch.setattr(support_bundle, "tool_report", lambda _names: {})
    target = tmp_path / "nested" / "support.json"

    saved_path = support_bundle.save_support_bundle(str(target))

    assert saved_path == str(target)
    assert json.loads(target.read_text(encoding="utf-8"))["format"] == (
        "wifisec-support-bundle"
    )
    assert list(target.parent.glob(".wifisec_support_*.tmp")) == []
