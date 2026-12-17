"""Hidden subprocess wrappers: no console flash on Windows."""
import os
from unittest.mock import patch

from wifisec.core import proc


def test_hidden_kwargs_windows():
    with patch.object(os, "name", "nt"):
        assert proc.hidden_kwargs() == {"creationflags": 0x08000000}


def test_hidden_kwargs_posix():
    with patch.object(os, "name", "posix"):
        assert proc.hidden_kwargs() == {}


def test_run_hidden_passes_flag_on_windows():
    with patch.object(os, "name", "nt"), patch.object(
            proc.subprocess, "run") as mock_run:
        proc.run_hidden(["netsh", "wlan", "show", "interfaces"],
                        capture_output=True)
    _, kwargs = mock_run.call_args
    assert kwargs["creationflags"] == 0x08000000
    assert kwargs["capture_output"] is True


def test_run_hidden_no_flag_on_posix():
    with patch.object(os, "name", "posix"), patch.object(
            proc.subprocess, "run") as mock_run:
        proc.run_hidden(["iw", "dev"], capture_output=True)
    _, kwargs = mock_run.call_args
    assert "creationflags" not in kwargs
