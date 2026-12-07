import pytest

from wifisec.core import diagnostics, signal_monitor


def test_signal_monitor_samples_at_interval_and_reports_progress(monkeypatch):
    clock = [0.0]
    samples = []
    monkeypatch.setattr(signal_monitor.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        signal_monitor.time,
        "sleep",
        lambda delay: clock.__setitem__(0, clock[0] + delay),
    )
    monkeypatch.setattr(
        signal_monitor,
        "read_wireless_link",
        lambda _interface: {"connection": "Connected", "signal": "-55"},
    )

    result = signal_monitor.collect_signal_samples(
        "wlan0",
        duration=3,
        interval=1,
        sample_callback=samples.append,
    )

    assert result == samples
    assert [sample["elapsed_seconds"] for sample in samples] == [0, 1, 2]
    assert all(sample["signal"] == "-55 dBm" for sample in samples)


def test_signal_monitor_cancels_without_waiting_for_full_duration(monkeypatch):
    checks = iter([False, True])
    samples = []
    monkeypatch.setattr(signal_monitor.time, "monotonic", lambda: 0.0)
    monkeypatch.setattr(
        signal_monitor,
        "read_wireless_link",
        lambda _interface: {"connection": "Connected", "signal": "80%"},
    )

    result = signal_monitor.collect_signal_samples(
        "Wi-Fi",
        duration=60,
        interval=2,
        cancel_check=lambda: next(checks),
        sample_callback=samples.append,
    )

    assert result == samples
    assert len(result) == 1


def test_signal_monitor_wraps_link_errors_and_validates_bounds(monkeypatch):
    monkeypatch.setattr(
        signal_monitor,
        "read_wireless_link",
        lambda _interface: (_ for _ in ()).throw(
            diagnostics.DiagnosticsError("link unavailable")
        ),
    )

    with pytest.raises(signal_monitor.SignalMonitorError, match="link unavailable"):
        signal_monitor.collect_signal_samples("wlan0", duration=1)
    with pytest.raises(ValueError, match="300 seconds"):
        signal_monitor.collect_signal_samples("wlan0", duration=301)
    with pytest.raises(ValueError, match="10 seconds"):
        signal_monitor.collect_signal_samples("wlan0", interval=11)
