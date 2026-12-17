"""Run background system commands without flashing console windows.

On Windows, a GUI app that shells out to netsh/git/etc. gets a console
window popping up for every call unless CREATE_NO_WINDOW is passed.
These wrappers add that flag on Windows and are plain pass-throughs
elsewhere. Use them for background commands only — not for launching
the app itself, installers, or anything the user should see.
"""
import os
import subprocess

_CREATE_NO_WINDOW = 0x08000000


def hidden_kwargs():
    """subprocess kwargs that keep the child console hidden on Windows."""
    if os.name == "nt":
        return {"creationflags": _CREATE_NO_WINDOW}
    return {}


def run_hidden(*args, **kwargs):
    kwargs.setdefault("creationflags", hidden_kwargs().get("creationflags", 0))
    if not kwargs["creationflags"]:
        kwargs.pop("creationflags")
    return subprocess.run(*args, **kwargs)


def popen_hidden(*args, **kwargs):
    kwargs.setdefault("creationflags", hidden_kwargs().get("creationflags", 0))
    if not kwargs["creationflags"]:
        kwargs.pop("creationflags")
    return subprocess.Popen(*args, **kwargs)


def check_output_hidden(*args, **kwargs):
    kwargs.setdefault("creationflags", hidden_kwargs().get("creationflags", 0))
    if not kwargs["creationflags"]:
        kwargs.pop("creationflags")
    return subprocess.check_output(*args, **kwargs)
