"""WiFi Security Suite - entry point."""
import os
import sys

from PySide6.QtWidgets import QApplication

from wifisec.ui.main_window import MainWindow


def main() -> int:
    if "--smoke-test" in sys.argv[1:]:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from wifisec.core import scanner
        from wifisec.ui import main_window
        from wifisec.ui.pages import dashboard

        def no_interfaces():
            return []

        scanner.get_wifi_interfaces = no_interfaces
        main_window.get_wifi_interfaces = no_interfaces
        dashboard.get_wifi_interfaces = no_interfaces
        app = QApplication(["WiFiSecuritySuite"])
        window = MainWindow(smoke_test=True)
        window.show()
        app.processEvents()
        for page in window.pages:
            window.stack.setCurrentWidget(page)
            app.processEvents()
            if window.stack.currentWidget() is not page:
                window.close()
                return 1
        window.close()
        app.processEvents()
        return 0

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
    