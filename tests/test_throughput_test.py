import json
import subprocess

import pytest

from wifisec.core import throughput_test


def test_iperf3_runs_bounded_client_and_parses_received_rate(monkeypatch):
    command_record = {}
    payload = {
        "end": {
            "sum_received": {"bits_per_second": 12_500_000},
            "sum_sent": {"bits_per_second": 13_000_000},
        },
    }

    def fake_run(command, **kwargs):
        command_record["command"] = command
        command_record["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    monkeypatch.setattr(throughput_test, "find_tool", lambda _name: "/usr/bin/iperf3")
    monkeypatch.setattr(throughput_test.subprocess, "run", fake_run)

    result = throughput_test.run_iperf3_client("192.168.1.20", 5202, 4)

    assert command_record["command"] == [
        "/usr/bin/iperf3", "--client", "192.168.1.20", "--port", "5202",
        "--time", "4", "--json",
    ]
    assert command_record["kwargs"]["timeout"] == 14
    assert command_record["kwargs"]["check"] is False
    assert result["direction"] == "received"
    assert result["megabits_per_second"] == 12.5


@pytest.mark.parametrize("address", ["example.com", "8.8.8.8", "2001:4860:4860::8888"])
def test_iperf3_rejects_non_local_or_non_literal_targets(address, monkeypatch):
    monkeypatch.setattr(
        throughput_test,
        "find_tool",
        lambda _name: pytest.fail("Must reject before checking for iperf3"),
    )

    with pytest.raises(throughput_test.ThroughputTestError, match="private"):
        throughput_test.run_iperf3_client(address)


@pytest.mark.parametrize(("port", "duration"), [(0, 5), (65536, 5), (5201, 0), (5201, 31)])
def test_iperf3_validates_port_and_duration(port, duration):
    with pytest.raises(throughput_test.ThroughputTestError):
        throughput_test.run_iperf3_client("192.168.1.20", port, duration)


def test_iperf3_reports_missing_optional_binary(monkeypatch):
    monkeypatch.setattr(throughput_test, "find_tool", lambda _name: None)

    with pytest.raises(throughput_test.ThroughputTestError, match="iperf3 is not installed"):
        throughput_test.run_iperf3_client("192.168.1.20")
