"""Bounded local throughput tests between two WiFi Security Suite instances."""
import hmac
import ipaddress
import json
import math
import secrets
import socket
import time

PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
PROTOCOL = "wifisec-throughput-v1"
MAX_TEST_DURATION = 30
SERVER_WAIT_SECONDS = 300
CHUNK_SIZE = 64 * 1024


class ThroughputTestError(Exception):
    """Raised when a requested throughput test cannot be performed safely."""


def _validate_target(address):
    try:
        target = ipaddress.ip_address(address.strip())
    except (AttributeError, ValueError) as error:
        raise ThroughputTestError(
            "Enter a literal private or local IP address for a device you control."
        ) from error
    if not any(target.version == network.version and target in network
               for network in PRIVATE_NETWORKS):
        raise ThroughputTestError(
            "Throughput tests are limited to private, link-local, or loopback IP addresses."
        )
    return str(target)


def _validate_port(port):
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ThroughputTestError("Port must be an integer from 1 to 65535.")


def _validate_duration(duration):
    if (
        not isinstance(duration, int)
        or isinstance(duration, bool)
        or not 1 <= duration <= MAX_TEST_DURATION
    ):
        raise ThroughputTestError(
            f"Test duration must be from 1 to {MAX_TEST_DURATION} seconds."
        )


def _send_json_line(connection, payload):
    connection.sendall(json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n")


def _receive_json_line(connection, timeout, cancel_check=None):
    deadline = time.monotonic() + timeout
    buffer = bytearray()
    while len(buffer) <= 4096:
        if cancel_check and cancel_check():
            raise ThroughputTestError("The local test server was stopped.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ThroughputTestError("Timed out waiting for the local test peer.")
        connection.settimeout(min(0.5, remaining))
        try:
            chunk = connection.recv(min(1024, 4097 - len(buffer)))
        except TimeoutError:
            continue
        if not chunk:
            raise ThroughputTestError("The local test peer closed the connection.")
        buffer.extend(chunk)
        if b"\n" in buffer:
            line, trailing = buffer.split(b"\n", 1)
            if trailing:
                raise ThroughputTestError("The local test peer sent an invalid response.")
            try:
                return json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ThroughputTestError(
                    "The local test peer sent an invalid response."
                ) from error
    raise ThroughputTestError("The local test peer sent an oversized response.")


def _is_local_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return any(
        address.version == network.version and address in network
        for network in PRIVATE_NETWORKS
    )


def _make_server_socket(port):
    server = None
    try:
        server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        server.bind(("::", port))
    except OSError:
        if server:
            server.close()
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
    server.listen(1)
    server.settimeout(0.25)
    return server


def run_local_throughput_server(
    port=5201,
    ready_callback=None,
    cancel_check=None,
    wait_seconds=SERVER_WAIT_SECONDS,
):
    """Wait for one authenticated local test, then stop the temporary server."""
    _validate_port(port)
    if (
        not isinstance(wait_seconds, int)
        or isinstance(wait_seconds, bool)
        or not 1 <= wait_seconds <= SERVER_WAIT_SECONDS
    ):
        raise ThroughputTestError(
            f"Server wait must be from 1 to {SERVER_WAIT_SECONDS} seconds."
        )

    token = secrets.token_urlsafe(24)
    try:
        server = _make_server_socket(port)
    except OSError as error:
        raise ThroughputTestError(f"Could not start the local test server: {error}") from error

    with server:
        if ready_callback:
            ready_callback({
                "port": server.getsockname()[1],
                "token": token,
                "address": "all local interfaces",
            })
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            if cancel_check and cancel_check():
                return {"status": "stopped"}
            try:
                connection, peer = server.accept()
            except TimeoutError:
                continue
            with connection:
                if not _is_local_address(peer[0]):
                    continue
                try:
                    request = _receive_json_line(connection, 5, cancel_check)
                except ThroughputTestError:
                    continue
                if (
                    not isinstance(request, dict)
                    or request.get("protocol") != PROTOCOL
                    or not isinstance(request.get("token"), str)
                    or not hmac.compare_digest(request["token"], token)
                ):
                    _send_json_line(connection, {"error": "Invalid one-time session key."})
                    continue
                duration = request.get("duration")
                try:
                    _validate_duration(duration)
                except ThroughputTestError:
                    _send_json_line(connection, {"error": "Invalid test duration."})
                    continue

                _send_json_line(connection, {"status": "ready"})
                received = 0
                transfer_deadline = time.monotonic() + duration + 5
                connection.settimeout(0.5)
                while time.monotonic() < transfer_deadline:
                    if cancel_check and cancel_check():
                        return {"status": "stopped"}
                    try:
                        chunk = connection.recv(CHUNK_SIZE)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    received += len(chunk)
                else:
                    raise ThroughputTestError(
                        "The client did not finish the bounded transfer in time."
                    )

                rate = received * 8 / duration
                result = {
                    "status": "complete",
                    "bytes_received": received,
                    "duration": duration,
                    "bits_per_second": rate,
                    "megabits_per_second": rate / 1_000_000,
                }
                _send_json_line(connection, result)
                return result
    return {"status": "expired"}


def run_local_throughput_client(address, port, duration, token):
    """Send bounded test data to a paired WiFi Security Suite server."""
    target = _validate_target(address)
    _validate_port(port)
    _validate_duration(duration)
    if not isinstance(token, str) or not token.strip() or len(token) > 128:
        raise ThroughputTestError("Enter the one-time session key shown by the server.")

    try:
        with socket.create_connection((target, port), timeout=5) as connection:
            connection.settimeout(2)
            _send_json_line(connection, {
                "protocol": PROTOCOL,
                "token": token.strip(),
                "duration": duration,
            })
            response = _receive_json_line(connection, 5)
            if not isinstance(response, dict):
                raise ThroughputTestError("The server returned an invalid response.")
            if response.get("error"):
                raise ThroughputTestError(response["error"])
            if response.get("status") != "ready":
                raise ThroughputTestError("The server did not accept the test.")

            deadline = time.monotonic() + duration
            payload = b"\x55" * CHUNK_SIZE
            sent = 0
            while time.monotonic() < deadline:
                try:
                    count = connection.send(payload)
                except TimeoutError:
                    continue
                if not count:
                    raise ThroughputTestError("The server closed during the test.")
                sent += count
            connection.shutdown(socket.SHUT_WR)
            response = _receive_json_line(connection, 10)
    except ThroughputTestError:
        raise
    except (OSError, TimeoutError) as error:
        raise ThroughputTestError(
            f"Could not complete the local throughput test: {error}"
        ) from error

    if not isinstance(response, dict):
        raise ThroughputTestError("The server returned an invalid result.")
    if response.get("status") != "complete":
        raise ThroughputTestError(response.get("error") or "The server returned no result.")
    try:
        bits_per_second = float(response["bits_per_second"])
    except (KeyError, TypeError, ValueError) as error:
        raise ThroughputTestError("The server returned an invalid throughput result.") from error
    if not math.isfinite(bits_per_second) or bits_per_second < 0:
        raise ThroughputTestError("The server returned an invalid throughput result.")
    return {
        "target": target,
        "port": port,
        "duration": duration,
        "direction": "sent",
        "bytes_transferred": sent,
        "bits_per_second": bits_per_second,
        "megabits_per_second": bits_per_second / 1_000_000,
    }
