"""Live latency sampling (single hidden pings) and rolling statistics.

Ping measures latency, not bandwidth: the dashboard panel is a stability
heartbeat (current/average/worst, jitter, loss), complementing the
Throughput Test page. Every sample is one short ``run_hidden`` call, so no
console window ever flashes on Windows.
"""
import ipaddress
import os
import re
import statistics
import subprocess
from collections import deque

from wifisec.core.proc import run_hidden

IS_WINDOWS = os.name == "nt"
PUBLIC_HOST = "1.1.1.1"

_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def parse_ping_output(output):
    """Return the round-trip time in ms from ping output, or None (loss)."""
    text = str(output or "")
    lowered = text.casefold()
    if any(phrase in lowered for phrase in (
        "request timed out", "destination host unreachable",
        "destination net unreachable", "100% packet loss",
        "100% loss", "could not find host", "unknown host",
        "name or service not known", "general failure",
    )):
        # A reply line can still be present on some locales; trust it first.
        match = _TIME_RE.search(text)
        if match and ("reply from" in lowered or "bytes from" in lowered):
            return float(match.group(1))
        return None
    if "time<1ms" in lowered.replace(" ", ""):
        return 0.5
    match = _TIME_RE.search(text)
    return float(match.group(1)) if match else None


def ping_command(host, timeout_ms=1500):
    if IS_WINDOWS:
        return ["ping", "-n", "1", "-w", str(timeout_ms), host]
    seconds = max(1, round(timeout_ms / 1000))
    return ["ping", "-c", "1", "-W", str(seconds), host]


def _valid_host(host):
    host = str(host or "").strip()
    if not host or not _HOST_RE.fullmatch(host):
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host  # plain hostname; argv form means no shell injection


def sample_ping(host, timeout_ms=1500):
    """One ping; returns ms as float, or None for loss/offline/bad host."""
    target = _valid_host(host)
    if not target:
        return None
    try:
        result = run_hidden(
            ping_command(target, timeout_ms),
            capture_output=True, text=True, errors="replace",
            timeout=timeout_ms / 1000 + 3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_ping_output(f"{result.stdout}\n{result.stderr}")


class PingTracker:
    """Rolling latency statistics over the most recent samples."""

    def __init__(self, host, max_samples=60):
        self.host = host
        self.samples = deque(maxlen=max_samples)  # float ms or None (loss)

    def add(self, value):
        self.samples.append(value)
        return self.stats()

    def stats(self):
        values = [value for value in self.samples if value is not None]
        total = len(self.samples)
        jitter = None
        if len(values) >= 2:
            diffs = [abs(b - a) for a, b in zip(values, values[1:], strict=False)]
            jitter = round(statistics.fmean(diffs), 1)
        return {
            "host": self.host,
            "current_ms": values[-1] if values and self.samples[-1] is not None else None,
            "average_ms": round(statistics.fmean(values), 1) if values else None,
            "worst_ms": max(values) if values else None,
            "best_ms": min(values) if values else None,
            "jitter_ms": jitter,
            "loss_percent": (
                round(100 * (total - len(values)) / total) if total else 0
            ),
            "sent": total,
            "received": len(values),
            "history": list(self.samples),
        }
