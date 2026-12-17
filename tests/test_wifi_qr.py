import pytest

from wifisec.core.wifi_qr import wifi_qr_payload, wifi_qr_png


def test_payload_for_wpa_network():
    assert (
        wifi_qr_payload("HomeNet", "secret123")
        == "WIFI:T:WPA;S:HomeNet;P:secret123;;"
    )


def test_payload_escapes_special_characters():
    payload = wifi_qr_payload('My;Net,work:5G', 'p@ss"word\\1')
    assert payload == 'WIFI:T:WPA;S:My\\;Net\\,work\\:5G;P:p@ss\\"word\\\\1;;'


def test_payload_for_open_and_hidden_networks():
    assert wifi_qr_payload("CafeWiFi") == "WIFI:T:nopass;S:CafeWiFi;;"
    assert (
        wifi_qr_payload("HiddenNet", "secret123", hidden=True)
        == "WIFI:T:WPA;S:HiddenNet;P:secret123;H:true;;"
    )


def test_payload_requires_ssid():
    with pytest.raises(ValueError):
        wifi_qr_payload("  ", "secret123")


def test_qr_png_bytes():
    png = wifi_qr_png("HomeNet", "secret123")
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(png) > 100
