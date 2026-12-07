"""Bounded read-only sampling of the current Wi-Fi link signal."""
import time

from wifisec.core.diagnostics import DiagnosticsError, read_wireless_link


class SignalMonitorError(Exception):
    """Raised when signal monitoring cannot read link details."""


def collect_signal_samples(interface, duration=30, interval=2, cancel_check=None,
                           sample_callback=None):
    if not 1 <= duration <= 300:
        raise ValueError("Monitor duration must be from 1 to 300 seconds.")
    if not 1 <= interval <= 10:
        raise ValueError("Sample interval must be from 1 to 10 seconds.")

    started = time.monotonic()
    samples = []
    try:
        while time.monotonic() - started < duration:
            if cancel_check and cancel_check():
                break
            elapsed = time.monotonic() - started
            try:
                wireless = read_wireless_link(interface)
            except DiagnosticsError as error:
                raise SignalMonitorError(str(error)) from error
            sample = {
                "elapsed_seconds": round(elapsed, 1),
                "signal": wireless.get("signal") or "Not reported",
                "connection": wireless.get("connection") or "Unknown",
            }
            if sample["signal"].lstrip("-").isdigit():
                sample["signal"] += " dBm"
            samples.append(sample)
            if sample_callback:
                sample_callback(sample)

            wait_until = min(started + duration, time.monotonic() + interval)
            while time.monotonic() < wait_until:
                if cancel_check and cancel_check():
                    return samples
                time.sleep(min(0.2, wait_until - time.monotonic()))
    except OSError as error:
        raise SignalMonitorError(f"Signal monitor wait failed: {error}") from error
    return samples
