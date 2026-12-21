"""Background workers so no subprocess call ever blocks the GUI."""
import traceback

from PySide6.QtCore import QThread, Signal

from wifisec.core import diagnostics, scanner
from wifisec.core.adapter_capabilities import get_adapter_capabilities
from wifisec.core.channel_analysis import analyze_channel_congestion
from wifisec.core.device_inventory import DeviceInventoryError, list_local_neighbors
from wifisec.core.diagnostics import run_connection_diagnostics
from wifisec.core.password_auditor import get_wifi_password, get_wifi_profiles
from wifisec.core.ping_monitor import PUBLIC_HOST, PingTracker, sample_ping
from wifisec.core.signal_monitor import collect_signal_samples
from wifisec.core.throughput_test import (
    run_local_throughput_client,
    run_local_throughput_server,
)
from wifisec.services.updater import check_for_updates
from wifisec.services.wifi_health import (
    collect_wifi_health_report,
    collect_wifi_health_snapshot,
)


class Worker(QThread):
    finished_ok = Signal(object)
    failed = Signal(str)
    log_line = Signal(str)

    def __init__(self, fn, *args, parent=None, **kwargs):
        super().__init__(parent)
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self.cancelled = False

    def cancel(self):
        self.cancelled = True

    def cancel_check(self):
        return self.cancelled

    def run(self):
        try:
            result = self._fn(*self._args, **self._kwargs)
            self.finished_ok.emit(result)
        except Exception:
            self.failed.emit(traceback.format_exc(limit=5))


class ScanWorker(Worker):
    """Scans networks on the given interface."""

    def __init__(self, interface):
        super().__init__(self._job, interface)

    def _job(self, interface):
        nets = scanner.scan_wifi(interface)
        return scanner.security_assessment(nets)


class AdapterCapabilitiesWorker(Worker):
    """Reads reported capabilities for a selected local Wi-Fi interface."""

    def __init__(self, interface):
        super().__init__(get_adapter_capabilities, interface)


class ChannelAnalysisWorker(Worker):
    """Runs a passive Wi-Fi scan and summarizes observed channel occupancy."""

    def __init__(self, interface):
        super().__init__(self._job, interface)

    def _job(self, interface):
        networks = scanner.scan_wifi(interface)
        return analyze_channel_congestion(networks)


class DeviceInventoryWorker(Worker):
    """Reads only OS-cached local neighbor entries."""

    def __init__(self):
        super().__init__(list_local_neighbors)

    def run(self):
        try:
            self.finished_ok.emit(self._fn(*self._args, **self._kwargs))
        except DeviceInventoryError as error:
            self.failed.emit(str(error))
        except Exception:
            self.failed.emit(traceback.format_exc(limit=5))


class ThroughputWorker(Worker):
    """Runs a bounded local client test against a paired app server."""

    def __init__(self, address, port, duration, token):
        super().__init__(run_local_throughput_client, address, port, duration, token)


class ThroughputServerWorker(Worker):
    """Hosts one authenticated, temporary local throughput test."""
    ready = Signal(object)

    def __init__(self, port, parent=None):
        super().__init__(
            run_local_throughput_server,
            port,
            ready_callback=self._emit_ready,
            cancel_check=self.cancel_check,
            parent=parent,
        )

    def _emit_ready(self, info):
        self.ready.emit(info)


class SignalMonitorWorker(Worker):
    sample = Signal(object)

    def __init__(self, interface, duration, interval):
        super().__init__(self._job, interface, duration, interval)

    def _job(self, interface, duration, interval):
        return collect_signal_samples(
            interface,
            duration,
            interval,
            cancel_check=self.cancel_check,
            sample_callback=self.sample.emit,
        )


class DiagnosticsWorker(Worker):
    """Collects local wireless and connectivity diagnostics off the UI thread."""

    def __init__(self, interface):
        super().__init__(run_connection_diagnostics, interface)


class HealthReportWorker(Worker):
    """Collects a local scan and builds a privacy-conscious health report."""

    progress = Signal(int, int, int)

    def __init__(self, interface, extended_seconds=0):
        super().__init__(self._job, interface, extended_seconds)

    def _job(self, interface, extended_seconds):
        return collect_wifi_health_report(
            interface, extended_seconds=extended_seconds,
            cancel_check=self.cancel_check,
            progress_callback=lambda done, total, scans: self.progress.emit(
                int(done), int(total), int(scans)),
        )


class PingMonitorWorker(Worker):
    """Samples gateway + public-host latency until cancelled."""

    sample = Signal(object)

    def __init__(self, interface=None, interval_seconds=1.0, parent=None):
        super().__init__(self._job, interface, interval_seconds, parent=parent)

    def _job(self, interface, interval_seconds):
        import time

        gateway = diagnostics.default_gateway(interface)
        trackers = {
            "gateway": PingTracker(gateway or "gateway unavailable"),
            "public": PingTracker(PUBLIC_HOST),
        }
        while not self.cancel_check():
            started = time.monotonic()
            results = {}
            results["gateway"] = trackers["gateway"].add(
                sample_ping(gateway) if gateway else None)
            if self.cancel_check():
                break
            results["public"] = trackers["public"].add(sample_ping(PUBLIC_HOST))
            results["gateway_host"] = gateway
            self.sample.emit(results)
            remaining = interval_seconds - (time.monotonic() - started)
            if remaining > 0:
                # Sleep in slices so Stop feels instant.
                deadline = time.monotonic() + remaining
                while time.monotonic() < deadline and not self.cancel_check():
                    time.sleep(min(0.05, deadline - time.monotonic()))
        return trackers


class HealthCheckWorker(Worker):
    """Collects a concise local Wi-Fi health snapshot."""

    def __init__(self, interface):
        super().__init__(collect_wifi_health_snapshot, interface)


class PasswordWorker(Worker):
    """Loads profiles and optionally their passwords."""

    def __init__(self, reveal=False):
        super().__init__(self._job, reveal)

    def _job(self, reveal):
        profiles = get_wifi_profiles()
        if reveal:
            for p in profiles:
                if self.cancel_check():
                    break
                p["password"] = get_wifi_password(p["name"]) or ""
        return profiles


class PentestWorker(Worker):
    """Runs the full audit_and_attack flow with live log forwarding."""

    def __init__(self, wordlist=None, iface=None, target_ssid=None,
                 max_targets=None, min_quality=None, connect=True,
                 use_pmkid=True, scan_clients_flag=True, hashcat_first=False):
        super().__init__(
            self._job, wordlist=wordlist, iface=iface,
            target_ssid=target_ssid, max_targets=max_targets,
            min_quality=min_quality, connect=connect,
            use_pmkid=use_pmkid, scan_clients_flag=scan_clients_flag,
            hashcat_first=hashcat_first,
        )

    def _job(self, **kwargs):
        from wifisec.core.pentest import audit_and_attack
        return audit_and_attack(
            cancel_check=self.cancel_check,
            log_callback=lambda m: self.log_line.emit(str(m)),
            **kwargs,
        )


class UpdateWorker(Worker):
    def __init__(self, force=False):
        super().__init__(check_for_updates, force=force)