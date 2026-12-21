"""Checked optional tools per platform."""
from wifisec.core import toolchain


def test_windows_tools_favour_tools_that_run_on_windows():
    assert toolchain.WINDOWS_TOOLS == ["hashcat", "etl2pcapng", "tshark", "nmap"]
    assert "hcxdumptool" not in toolchain.WINDOWS_TOOLS
    assert "hcxpcapngtool" not in toolchain.WINDOWS_TOOLS


def test_linux_tools_keep_capture_pipeline_and_add_inspection_tools():
    for name in ("airmon-ng", "airodump-ng", "hcxdumptool",
                 "hcxpcapngtool", "hashcat", "tshark", "nmap"):
        assert name in toolchain.LINUX_TOOLS


def test_every_checked_tool_has_install_hint():
    for name in toolchain.WINDOWS_TOOLS + toolchain.LINUX_TOOLS:
        assert toolchain.INSTALL_HINTS.get(name)
