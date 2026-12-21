"""Ping parsing, statistics, and hidden-command behaviour."""
import subprocess

from wifisec.core import ping_monitor
from wifisec.core.ping_monitor import PingTracker, parse_ping_output, sample_ping


def test_parse_windows_and_linux_replies():
    assert parse_ping_output("Reply from 192.168.1.1: bytes=32 time=3ms TTL=64") == 3
    assert parse_ping_output("64 bytes from 1.1.1.1: icmp_seq=1 time=12.4 ms") == 12.4
    assert parse_ping_output("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64") == 0.5


def test_parse_loss_and_unreachable():
    assert parse_ping_output("Request timed out.") is None
    assert parse_ping_output("Destination host unreachable.") is None
    assert parse_ping_output("1 packets transmitted, 0 received, 100% packet loss") is None
    assert parse_ping_output("") is None


def test_tracker_stats_jitter_and_loss():
    tracker = PingTracker("1.1.1.1")
    for value in (10.0, 20.0, None, 30.0):
        stats = tracker.add(value)
    assert stats["current_ms"] == 30.0
    assert stats["average_ms"] == 20.0
    assert stats["worst_ms"] == 30.0
    assert stats["jitter_ms"] == 10.0
    assert stats["loss_percent"] == 25
    assert stats["sent"] == 4 and stats["received"] == 3


def test_tracker_offline_has_no_current():
    tracker = PingTracker("gateway")
    stats = tracker.add(None)
    assert stats["current_ms"] is None
    assert stats["average_ms"] is None
    assert stats["loss_percent"] == 100


def test_sample_ping_rejects_shell_metacharacters(monkeypatch):
    monkeypatch.setattr(
        ping_monitor, "run_hidden",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")))
    assert sample_ping("1.1.1.1; rm -rf /") is None
    assert sample_ping("") is None


def test_sample_ping_uses_argv_and_parses(monkeypatch):
    seen = {}

    def fake_run(command, **kwargs):
        seen["command"] = command
        return subprocess.CompletedProcess(
            command, 0, "64 bytes from 1.1.1.1: time=9.5 ms", "")

    monkeypatch.setattr(ping_monitor, "run_hidden", fake_run)
    assert sample_ping("1.1.1.1") == 9.5
    assert seen["command"][-1] == "1.1.1.1"
    assert "ping" == seen["command"][0]
