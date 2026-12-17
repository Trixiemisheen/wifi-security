"""Shared test fixtures.

The UI tests create a QApplication and assorted widgets. If those Qt
objects are left for the interpreter to tear down in arbitrary order at
exit, the process can segfault after pytest has already reported success
(observed in CI: "146 passed" followed by exit code 139). Owning one
application object for the whole session and deleting widgets explicitly
before it goes away avoids that shutdown crash.
"""
import gc

import pytest


@pytest.fixture(scope="session", autouse=True)
def qapp():
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:  # pragma: no cover - Qt unavailable
        yield None
        return

    app = QApplication.instance() or QApplication([])
    yield app

    for widget in app.topLevelWidgets():
        widget.close()
        widget.deleteLater()
    app.processEvents()
    gc.collect()
    app.processEvents()
    app.quit()
    app.processEvents()
