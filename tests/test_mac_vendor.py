from wifisec.core.mac_vendor import vendor_for_mac


def test_vendor_for_known_oui():
    assert vendor_for_mac("B8:27:EB:12:34:56") == "Raspberry Pi Foundation"
    assert vendor_for_mac("3C:15:C2:12:34:56") == "Apple, Inc."


def test_vendor_for_randomised_mac():
    assert vendor_for_mac("02:11:22:33:44:55") == "Randomised MAC"
    assert vendor_for_mac("DA:A6:32:12:34:56") == "Randomised MAC"


def test_vendor_for_invalid_mac():
    assert vendor_for_mac("not-a-mac") is None
    assert vendor_for_mac("") is None
    assert vendor_for_mac(None) is None
