"""Bounded iperf3 client test against an explicitly supplied private address."""
import ipaddress
import json
import subprocess

from wifisec.core.toolchain import find_tool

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


class ThroughputTestError(Exception):
    """Raised when a requested throughput test cannot be performed safely."""


def _validate_target(address):
    try:
        target = ipaddress.ip_address(address.strip())
    except (AttributeError, ValueError) as error:
        raise ThroughputTestError(
            "Enter a literal private or local IP address for a server you control."
        ) from error
    if not any(target.version == network.version and target in network
               for network in PRIVATE_NETWORKS):
        raise ThroughputTestError(
            "Throughput tests are limited to private, link-local, or loopback IP addresses."
        )
    return str(target)


def run_iperf3_client(address, port=5201, duration=5):
    target = _validate_target(address)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ThroughputTestError("Port must be an integer from 1 to 65535.")
    if not isinstance(duration, int) or isinstance(duration, bool) or not 1 <= duration <= 30:
        raise ThroughputTestError("Test duration must be from 1 to 30 seconds.")

    executable = find_tool("iperf3")
    if not executable:
        raise ThroughputTestError(
            "iperf3 is not installed. Install it on this device and on the "
            "authorized server before running a test."
        )

    command = [
        executable,
        "--client",
        target,
        "--port",
        str(port),
        "--time",
        str(duration),
        "--json",
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=duration + 10,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ThroughputTestError("iperf3 exceeded its bounded test timeout.") from error
    except OSError as error:
        raise ThroughputTestError(f"Could not start iperf3: {error}") from error
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise ThroughputTestError(detail or f"iperf3 exited with code {result.returncode}.")

    try:
        output = json.loads(result.stdout)
        end = output["end"]
        measurement = end.get("sum_received") or end["sum_sent"]
        bits_per_second = float(measurement["bits_per_second"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise ThroughputTestError("iperf3 returned unrecognized JSON results.") from error

    return {
        "target": target,
        "port": port,
        "duration": duration,
        "direction": "received" if end.get("sum_received") else "sent",
        "bits_per_second": bits_per_second,
        "megabits_per_second": bits_per_second / 1_000_000,
    }
