import socket
import threading

import pytest

from wifisec.core import throughput_test


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@pytest.mark.parametrize("address", [
    "example.com",
    "8.8.8.8",
    "2001:4860:4860::8888",
])
def test_client_rejects_non_local_or_non_literal_targets(address):
    with pytest.raises(throughput_test.ThroughputTestError, match="private"):
        throughput_test.run_local_throughput_client(address, 5201, 1, "key")


@pytest.mark.parametrize(
    ("port", "duration"),
    [(0, 1), (65536, 1), (5201, 0), (5201, 31)],
)
def test_client_validates_port_and_duration(port, duration):
    with pytest.raises(throughput_test.ThroughputTestError):
        throughput_test.run_local_throughput_client(
            "192.168.1.20", port, duration, "key")


def test_client_requires_a_session_key():
    with pytest.raises(throughput_test.ThroughputTestError, match="one-time session key"):
        throughput_test.run_local_throughput_client("192.168.1.20", 5201, 1, "")


def test_paired_local_test_runs_without_iperf():
    port = _free_port()
    ready = threading.Event()
    server_info = {}
    server_result = {}

    def on_ready(info):
        server_info.update(info)
        ready.set()

    def serve():
        try:
            server_result["result"] = throughput_test.run_local_throughput_server(
                port,
                ready_callback=on_ready,
                wait_seconds=5,
            )
        except Exception as error:
            server_result["error"] = error

    server_thread = threading.Thread(target=serve, daemon=True)
    server_thread.start()
    assert ready.wait(3)

    client_result = throughput_test.run_local_throughput_client(
        "127.0.0.1", port, 1, server_info["token"])
    server_thread.join(3)

    assert not server_thread.is_alive()
    assert "error" not in server_result
    assert client_result["direction"] == "sent"
    assert client_result["bytes_transferred"] > 0
    assert client_result["megabits_per_second"] > 0
    assert server_result["result"]["status"] == "complete"
    assert server_result["result"]["bytes_received"] > 0


def test_server_rejects_wrong_key_then_accepts_valid_session():
    port = _free_port()
    ready = threading.Event()
    server_info = {}
    server_result = {}

    def serve():
        try:
            server_result["result"] = throughput_test.run_local_throughput_server(
                port,
                ready_callback=lambda info: (server_info.update(info), ready.set()),
                wait_seconds=5,
            )
        except Exception as error:
            server_result["error"] = error

    server_thread = threading.Thread(target=serve, daemon=True)
    server_thread.start()
    assert ready.wait(3)

    with pytest.raises(throughput_test.ThroughputTestError, match="Invalid one-time"):
        throughput_test.run_local_throughput_client("127.0.0.1", port, 1, "wrong-key")

    result = throughput_test.run_local_throughput_client(
        "127.0.0.1", port, 1, server_info["token"])
    server_thread.join(3)

    assert not server_thread.is_alive()
    assert "error" not in server_result
    assert result["bytes_transferred"] > 0


def test_server_stops_when_cancelled():
    port = _free_port()
    ready = threading.Event()
    cancelled = threading.Event()
    server_result = {}

    def serve():
        server_result["result"] = throughput_test.run_local_throughput_server(
            port,
            ready_callback=lambda _info: ready.set(),
            cancel_check=cancelled.is_set,
            wait_seconds=5,
        )

    server_thread = threading.Thread(target=serve, daemon=True)
    server_thread.start()
    assert ready.wait(3)
    cancelled.set()
    server_thread.join(2)

    assert not server_thread.is_alive()
    assert server_result["result"] == {"status": "stopped"}
