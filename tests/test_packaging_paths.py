import ntpath
import os

from wifisec.core import config


def test_frozen_onedir_uses_bundled_internal_data_directory(monkeypatch):
    monkeypatch.setattr(config.os, "path", ntpath)
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "platform", "win32")
    monkeypatch.setattr(config.sys, "executable", r"C:\Suite\WiFiSecuritySuite.exe")
    monkeypatch.setattr(config.sys, "_MEIPASS", r"C:\Suite\_internal", raising=False)
    monkeypatch.delenv("APPIMAGE", raising=False)

    base_dir = config._get_base_dir(
        r"C:\Suite\_internal\wifisec\core\config.pyc"
    )

    assert base_dir == r"C:\Suite\_internal"


def test_frozen_onefile_uses_directory_next_to_executable(monkeypatch):
    monkeypatch.setattr(config.os, "path", ntpath)
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "platform", "win32")
    monkeypatch.setattr(config.sys, "executable", r"C:\Portable\WiFiSecuritySuite.exe")
    monkeypatch.setattr(
        config.sys, "_MEIPASS", r"C:\Users\Trixie\Temp\_MEI12345", raising=False
    )
    monkeypatch.delenv("APPIMAGE", raising=False)

    base_dir = config._get_base_dir(
        r"C:\Users\Trixie\Temp\_MEI12345\wifisec\core\config.pyc"
    )

    assert base_dir == r"C:\Portable"


def test_appimage_uses_xdg_user_data_directory(monkeypatch):
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "platform", "linux")
    monkeypatch.setattr(
        config.sys, "executable", "/tmp/.mount-wifisec/usr/bin/WiFiSecuritySuite"
    )
    monkeypatch.setattr(config.sys, "_MEIPASS", "/tmp/_MEI12345", raising=False)
    monkeypatch.setenv("APPIMAGE", "/home/user/Downloads/WiFiSecuritySuite.AppImage")
    monkeypatch.setenv("XDG_DATA_HOME", "/home/user/.local/share")

    base_dir = config._get_base_dir(
        "/tmp/_MEI12345/wifisec/core/config.pyc"
    )

    assert base_dir == "/home/user/.local/share/wifisec-suite"


def test_appimage_ignores_relative_xdg_data_home(monkeypatch):
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "platform", "linux")
    monkeypatch.setattr(config.sys, "executable", "/tmp/WiFiSecuritySuite")
    monkeypatch.setenv("APPIMAGE", "/home/user/WiFiSecuritySuite.AppImage")
    monkeypatch.setenv("XDG_DATA_HOME", "relative/path")
    monkeypatch.setenv("HOME", "/home/user")

    base_dir = config._get_base_dir("/tmp/_MEI12345/wifisec/core/config.pyc")

    assert base_dir == "/home/user/.local/share/wifisec-suite"


def test_frozen_resources_use_pyinstaller_bundle_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "_MEIPASS", str(tmp_path), raising=False)

    assert config.resource_path("packaging", "icons", "wifisec-suite.png") == str(
        tmp_path / "packaging" / "icons" / "wifisec-suite.png"
    )


def test_source_resources_use_project_directory(monkeypatch):
    monkeypatch.setattr(config.sys, "frozen", False, raising=False)

    assert config.resource_path("packaging", "icons", "wifisec-suite.png") == os.path.join(
        config.BASE_DIR,
        "packaging",
        "icons",
        "wifisec-suite.png",
    )
