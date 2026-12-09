#!/usr/bin/env python3
"""Build script for creating standalone executables.

Usage:
    python build_exe.py              # Build for current platform
    python build_exe.py --clean      # Clean build artifacts first
    python build_exe.py --onefile    # Build single executable file
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.resolve()
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"


def clean() -> None:
    """Remove build artifacts."""
    print("Cleaning build artifacts...")
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    spec_file = PROJECT_ROOT / "ddos_detection.spec"
    if spec_file.exists():
        spec_file.unlink()
    print("Clean complete.")


def build(onefile: bool = False) -> int:
    """Build the executable using PyInstaller."""
    print(f"Building DDoS Detection executable for {platform.system()}...")

    # Ensure dependencies are installed
    print("Checking dependencies...")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-e", ".[gui]"],
        cwd=PROJECT_ROOT,
        check=True,
    )

    # Build command
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--name=DDoS-Detection",
        "--noconfirm",
        "--windowed",  # No console window
        # Include data files
        "--add-data",
        f"ddos_detection/web/templates{';' if platform.system() == 'Windows' else ':'}ddos_detection/web/templates",
        "--add-data",
        f"ddos_detection/web/static{';' if platform.system() == 'Windows' else ':'}ddos_detection/web/static",
        # Hidden imports
        "--hidden-import=ddos_detection",
        "--hidden-import=ddos_detection.gui.app",
        "--hidden-import=ddos_detection.gui.main_window",
        "--hidden-import=ddos_detection.web.app",
        "--hidden-import=ddos_detection.web.events",
        "--hidden-import=ddos_detection.web.security",
        "--hidden-import=engineio.async_drivers.threading",
        "--hidden-import=sklearn.utils._cython_blas",
        "--hidden-import=sklearn.utils._heap",
        "--hidden-import=sklearn.utils._sorting",
        "--hidden-import=sklearn.utils._vector_sentinel",
        "--hidden-import=sklearn.neighbors._partition_nodes",
        # Exclude unnecessary modules
        "--exclude-module=tkinter",
        "--exclude-module=matplotlib",
        "--exclude-module=pandas",
        "--exclude-module=PIL",
        "--exclude-module=cv2",
        "--exclude-module=pytest",
    ]

    if onefile:
        cmd.append("--onefile")
    else:
        cmd.append("--onedir")

    # Entry point
    cmd.append("ddos_detection/gui/app.py")

    print(f"Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=PROJECT_ROOT)

    if result.returncode == 0:
        print(f"\n✅ Build successful!")
        print(f"Executable location: {DIST_DIR}")
        if platform.system() == "Windows":
            exe_path = DIST_DIR / "DDoS-Detection" / "DDoS-Detection.exe"
        elif platform.system() == "Darwin":
            exe_path = DIST_DIR / "DDoS Detection.app"
        else:
            exe_path = DIST_DIR / "DDoS-Detection" / "DDoS-Detection"
        if exe_path.exists():
            print(f"Run: {exe_path}")
    else:
        print(f"\n❌ Build failed with code {result.returncode}")

    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Build DDoS Detection executable")
    parser.add_argument("--clean", action="store_true", help="Clean build artifacts first")
    parser.add_argument("--onefile", action="store_true", help="Build single executable file")
    args = parser.parse_args()

    if args.clean:
        clean()

    return build(onefile=args.onefile)


if __name__ == "__main__":
    sys.exit(main())
