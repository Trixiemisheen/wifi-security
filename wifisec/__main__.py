"""Module entry point used when relaunching with elevated privileges."""
import os
import sys


def main():
    if "--skip-update-check" in sys.argv:
        sys.argv.remove("--skip-update-check")
        os.environ["WIFI_SUITE_SKIP_UPDATE_CHECK"] = "1"

    from wifisec.ui.main_window import run

    raise SystemExit(run())


if __name__ == "__main__":
    main()
