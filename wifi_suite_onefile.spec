# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hiddenimports = collect_submodules("wifisec") + ["tabulate"]

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[],
    datas=[("packaging/icons/wifisec-suite.png", "packaging/icons")]
    + collect_data_files("manuf"),
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="WiFiSecuritySuite",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon="packaging/icons/wifisec-suite.ico",
    disable_windowed_traceback=False,
)
