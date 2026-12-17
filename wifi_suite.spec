# -*- mode: python ; coding: utf-8 -*-
import sys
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
    [],
    exclude_binaries=True,
    name="WiFiSecuritySuite",
    console=False,          # GUI app — no console window
    icon="packaging/icons/wifisec-suite.ico",
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="wifisec-suite",
)