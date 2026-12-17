from wifisec.ui.presentation import (
    BAD,
    GOOD,
    WARN,
    event_colour,
    security_colour,
    signal_bars,
)


def test_signal_bars():
    assert signal_bars(0) == "▁▁▁▁"
    assert signal_bars(10) == "▂▁▁▁"
    assert signal_bars(50) == "▂▄▆▁"
    assert signal_bars(100) == "▂▄▆█"
    assert signal_bars("82%") == "▂▄▆█"
    assert signal_bars("unknown") == "----"
    assert signal_bars(None) == "----"


def test_security_colour():
    assert security_colour("WPA3") == GOOD
    assert security_colour("WPA2") == GOOD
    assert security_colour("WPA") == WARN
    assert security_colour("WEP") == BAD
    assert security_colour("OPEN") == BAD


def test_event_colour():
    assert event_colour("possible_rogue_ap") == BAD
    assert event_colour("security_downgrade") == BAD
    assert event_colour("new") == WARN
