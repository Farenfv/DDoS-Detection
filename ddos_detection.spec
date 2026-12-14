# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec file for building standalone executable."""

import os
import sys
from pathlib import Path

# Get the package directory
package_dir = Path(SPECPATH) / "ddos_detection"

a = Analysis(
    ["ddos_detection/gui/app.py"],
    pathex=[SPECPATH],
    binaries=[],
    datas=[
        # Include web templates and static files
        (str(package_dir / "web" / "templates"), "ddos_detection/web/templates"),
        (str(package_dir / "web" / "static"), "ddos_detection/web/static"),
    ],
    hiddenimports=[
        # Core modules
        "ddos_detection",
        "ddos_detection.config",
        "ddos_detection.core.detector",
        "ddos_detection.core.monitor",
        "ddos_detection.core.service",
        "ddos_detection.core.traffic",
        "ddos_detection.core.sample_traffic",
        "ddos_detection.utils.logger",
        "ddos_detection.utils.validators",
        "ddos_detection.gui",
        "ddos_detection.gui.main_window",
        "ddos_detection.gui.app",
        "ddos_detection.web",
        "ddos_detection.web.app",
        "ddos_detection.web.events",
        "ddos_detection.web.security",
        # Dependencies
        "flask",
        "flask_socketio",
        "engineio",
        "engineio.async_drivers.threading",
        "scapy",
        "scapy.all",
        "scapy.layers.inet",
        "scapy.layers.inet6",
        "scapy.utils",
        "sklearn",
        "sklearn.ensemble",
        "sklearn.tree",
        "sklearn.utils",
        "sklearn.utils._cython_blas",
        "sklearn.utils._heap",
        "sklearn.utils._sorting",
        "sklearn.utils._vector_sentinel",
        "sklearn.neighbors",
        "sklearn.neighbors._partition_nodes",
        "numpy",
        "numpy.core",
        "numpy.core._methods",
        "psutil",
        "prometheus_client",
        "dotenv",
        "PyQt6",
        "PyQt6.QtCore",
        "PyQt6.QtGui",
        "PyQt6.QtWidgets",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "pandas",
        "PIL",
        "cv2",
        "pytest",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="DDoS-Detection",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # Set to True for debugging
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,  # Add path to .ico file if available
)

# For macOS app bundle.  NOTE: this spec builds a onefile executable
# (binaries/datas go straight into EXE); build_exe.py defaults to --onedir
# unless --onefile is passed.  Keep the bundle name in sync with
# build_exe.py and release.yml ("DDoS-Detection.app").
if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="DDoS-Detection.app",
        icon=None,
        bundle_identifier="com.ddos-detection.app",
    )
