import json
import subprocess

from wifisec.core import device_inventory
from wifisec.ui import workers


def test_linux_inventory_reads_cached_neighbors_and_filters_invalid_entries(monkeypatch):
    rows = [
        {
            "dst": "192.168.1.20",
            "lladdr": "02:11:22:33:44:55",
            "dev": "wlan0",
            "state": ["REACHABLE"],
        },
        {
            "dst": "192.168.1.21",
            "lladdr": "00:00:00:00:00:00",
            "dev": "wlan0",
            "state": "STALE",
        },
        {
            "dst": "192.168.1.22",
            "lladdr": "02:11:22:33:44:66",
            "dev": "wlan0",
            "state": ["FAILED"],
        },
    ]
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

    monkeypatch.setattr(device_inventory, "IS_WINDOWS", False)
    monkeypatch.setattr(device_inventory.subprocess, "run", fake_run)

    result = device_inventory.list_local_neighbors()

    assert commands == [["ip", "-j", "neigh", "show"]]
    assert result == [{
        "ip": "192.168.1.20",
        "mac": "02:11:22:33:44:55",
        "vendor": "Randomised MAC",
        "interface": "wlan0",
        "state": "REACHABLE",
    }]


def test_windows_inventory_uses_structured_neighbor_output(monkeypatch):
    data = {
        "IPAddress": "192.168.1.40",
        "LinkLayerAddress": "02-11-22-33-44-77",
        "InterfaceAlias": "Wi-Fi",
        "State": "Reachable",
    }

    def fake_run(command, **kwargs):
        assert command[0] == "powershell.exe"
        assert "Get-NetNeighbor" in command[-1]
        assert kwargs["encoding"] == "mbcs"
        assert kwargs["timeout"] == device_inventory.WINDOWS_COMMAND_TIMEOUT
        return subprocess.CompletedProcess(command, 0, json.dumps(data), "")

    monkeypatch.setattr(device_inventory, "IS_WINDOWS", True)
    monkeypatch.setattr(device_inventory.subprocess, "run", fake_run)

    assert device_inventory.list_local_neighbors() == [{
        "ip": "192.168.1.40",
        "mac": "02:11:22:33:44:77",
        "vendor": "Randomised MAC",
        "interface": "Wi-Fi",
        "state": "Reachable",
    }]


def test_windows_inventory_uses_longer_timeout_for_powershell_startup(monkeypatch):
    seen = {}

    def fake_run(_command, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess([], 0, "[]", "")

    monkeypatch.setattr(device_inventory, "IS_WINDOWS", True)
    monkeypatch.setattr(device_inventory.subprocess, "run", fake_run)

    assert device_inventory.list_local_neighbors() == []
    assert seen["timeout"] == 30


def test_inventory_worker_reports_readable_domain_errors(monkeypatch):
    worker = workers.DeviceInventoryWorker()
    errors = []
    worker._fn = lambda: (_ for _ in ()).throw(
        device_inventory.DeviceInventoryError("Reading the local neighbor cache timed out.")
    )
    worker.failed.connect(errors.append)

    worker.run()

    assert errors == ["Reading the local neighbor cache timed out."]
