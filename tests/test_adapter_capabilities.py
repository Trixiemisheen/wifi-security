import pytest

from wifisec.core import adapter_capabilities, scanner

WINDOWS_DRIVERS = """
Interface name : Wi-Fi
Driver : Intel(R) Wi-Fi
Vendor : Intel Corporation
Radio types supported : 802.11a/b/g/n/ac/ax
Number of supported bands : 2
    2.4 GHz [ 1 - 13 ]
    5 GHz [ 36 - 165 ]
Authentication and cipher supported in infrastructure mode:
    WPA2-Personal CCMP
    WPA3-Personal GCMP
Interface name : Wi-Fi 2
Driver : Second adapter
Radio types supported : 802.11b/g/n
Number of supported bands : 1
    2.4 GHz [ 1 - 11 ]
"""


def test_windows_parser_normalizes_standards_and_selects_adapter():
    details = adapter_capabilities.parse_windows_driver_output(
        WINDOWS_DRIVERS, "Wi-Fi 2")

    assert details["interface"] == "Wi-Fi 2"
    assert details["driver"] == "Second adapter"
    assert details["standards"] == ["802.11b", "802.11g", "802.11n"]
    assert details["bands"] == ["2.4 GHz"]


def test_windows_parser_supports_french_labels():
    output = """Nom de l’interface : Wi-Fi
Pilote : Carte sans fil
Types de radio pris en charge : 802.11b/g/n/ac
Nombre de bandes prises en charge : 1
    2.4 GHz [ 1 - 13 ]
"""

    details = adapter_capabilities.parse_windows_driver_output(output, "Wi-Fi")

    assert details["interface"] == "Wi-Fi"
    assert details["driver"] == "Carte sans fil"
    assert details["standards"] == ["802.11b", "802.11g", "802.11n", "802.11ac"]
    assert details["bands"] == ["2.4 GHz"]


def test_windows_parser_errors_when_requested_adapter_is_not_reported():
    with pytest.raises(adapter_capabilities.AdapterCapabilitiesError,
                       match="did not report driver capabilities"):
        adapter_capabilities.parse_windows_driver_output(
            WINDOWS_DRIVERS, "Missing adapter")


def test_windows_parser_errors_when_output_has_no_capabilities():
    with pytest.raises(adapter_capabilities.AdapterCapabilitiesError,
                       match="did not report adapter driver capabilities"):
        adapter_capabilities.parse_windows_driver_output("", "Wi-Fi")


def test_windows_collector_returns_the_selected_adapter(monkeypatch):
    monkeypatch.setattr(adapter_capabilities, "IS_WINDOWS", True)
    monkeypatch.setattr(
        adapter_capabilities, "_run", lambda _command: WINDOWS_DRIVERS)

    details = adapter_capabilities.get_adapter_capabilities("Wi-Fi 2")

    assert details["interface"] == "Wi-Fi 2"
    assert details["driver"] == "Second adapter"


def test_linux_phy_parser_extracts_bands_standards_and_modes():
    output = """Wiphy phy0
    Supported interface modes:
         * managed
         * AP
         * monitor
Band 1:
    Frequencies:
        * 2412 MHz [1] (20.0 dBm)
        * 5180 MHz [36] (20.0 dBm)
        * 5955 MHz [1] (disabled)
    HT Capabilities (0x1234)
    VHT Capabilities (0x1234)
    HE Iftypes: managed
Band 2:
    EHT Iftypes: managed
"""

    details = adapter_capabilities.parse_linux_phy_output(
        output, "wlan0", "iwlwifi")

    assert details["interface"] == "wlan0"
    assert details["driver"] == "iwlwifi"
    assert details["standards"] == [
        "802.11ac (VHT)", "802.11ax (HE)", "802.11be (EHT)", "802.11n (HT)",
    ]
    assert details["bands"] == ["2.4 GHz", "5 GHz"]
    assert details["interface_modes"] == ["AP", "managed", "monitor"]


def test_linux_collector_maps_interface_to_wireless_phy(monkeypatch):
    calls = []

    def fake_run(command):
        calls.append(command)
        if command == ["iw", "dev", "wlan0", "info"]:
            return "Interface wlan0\n\twiphy 3\n"
        if command == ["iw", "phy", "phy3", "info"]:
            return "Band 1:\n    * 2412 MHz [1] (20.0 dBm)\n"
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(adapter_capabilities, "IS_WINDOWS", False)
    monkeypatch.setattr(adapter_capabilities, "_run", fake_run)
    monkeypatch.setattr(adapter_capabilities.os.path, "exists", lambda _path: True)
    monkeypatch.setattr(
        adapter_capabilities.os.path, "realpath", lambda _path: "/sys/drivers/iwlwifi")

    result = adapter_capabilities.get_adapter_capabilities("wlan0")

    assert result["interface"] == "wlan0"
    assert result["driver"] == "iwlwifi"
    assert result["bands"] == ["2.4 GHz"]
    assert calls == [
        ["iw", "dev", "wlan0", "info"],
        ["iw", "phy", "phy3", "info"],
    ]


def test_windows_interface_listing_accepts_french_nom_label(monkeypatch):
    monkeypatch.setattr(scanner, "IS_WINDOWS", True)
    monkeypatch.setattr(
        scanner, "_run_text_command",
        lambda *_args, **_kwargs: type("Result", (), {
            "stdout": "    Nom : Wi-Fi\n    State : connected\n",
        })(),
    )

    assert scanner.get_wifi_interfaces() == ["Wi-Fi"]
