import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from wifisec.ui.first_run_dialog import FirstRunDialog


def test_first_run_dialog_summarizes_interfaces_privileges_and_tools():
    app = QApplication.instance() or QApplication([])

    dialog = FirstRunDialog(
        ["Wi-Fi", "Wi-Fi 2"],
        False,
        {"hashcat": "C:\\tools\\hashcat.exe", "airmon-ng": None},
    )

    assert dialog.interfaces_label.text() == "Wi-Fi, Wi-Fi 2"
    assert dialog.privilege_label.text() == "Standard user"
    assert "hashcat: Available" in dialog.tools_label.text()
    assert "airmon-ng: Not found" in dialog.tools_label.text()
    assert dialog.open_tools_button.text() == "Open tools folder"

    dialog.close()
    del app
