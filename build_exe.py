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
    # NOTE: ddos_detection.spec in the repo root is tracked in git; PyInstaller
    # regenerates it on every build, so --clean must not delete it.
    print("Clean complete.")


def build(onefile: bool = False) -> int:
    """Build the executable using PyInstaller."""
    print(f"Building DDoS Detection executable for {platform.system()}...")

    # Ensure dependencies are installed
    print("Checking dependencies...")
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-e", ".[gui,build]"],
            cwd=PROJECT_ROOT,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        # NOTE: keep status prints ASCII-only.  The Windows release runner's
        # cp1252 console crashed build_exe.py *after* a successful PyInstaller
        # build when it tried to print an emoji (UnicodeEncodeError), which
        # is why the v2.1.0 release never published.
        print(f"\n[ERROR] Dependency install failed with code {exc.returncode}")
        return exc.returncode or 1

    # PyInstaller --add-data uses ';' on Windows and ':' elsewhere.
    sep = ";" if platform.system() == "Windows" else ":"
    templates = f"ddos_detection/web/templates{sep}ddos_detection/web/templates"
    static = f"ddos_detection/web/static{sep}ddos_detection/web/static"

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
        templates,
        "--add-data",
        static,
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
        print("\n[OK] Build successful!")
        print(f"Executable location: {DIST_DIR}")
        # --onefile puts a bare executable in dist/; --onedir nests it.
        if platform.system() == "Darwin" and not onefile:
            exe_path = DIST_DIR / "DDoS Detection.app"
        elif onefile:
            exe_path = DIST_DIR / "DDoS-Detection.exe"
            if platform.system() != "Windows":
                exe_path = DIST_DIR / "DDoS-Detection"
        elif platform.system() == "Windows":
            exe_path = DIST_DIR / "DDoS-Detection" / "DDoS-Detection.exe"
        else:
            exe_path = DIST_DIR / "DDoS-Detection" / "DDoS-Detection"
        if exe_path.exists():
            print(f"Run: {exe_path}")
    else:
        print(f"\n[ERROR] Build failed with code {result.returncode}")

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
