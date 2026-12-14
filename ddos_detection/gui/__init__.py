"""Desktop GUI application for DDoS Detection System.

``run_app`` and ``main`` are loaded lazily (see :func:`__getattr__`) so
that importing this package -- e.g. by tooling that only needs the core --
does not require PyQt6 to be installed.
"""

from __future__ import annotations

from typing import Any

__all__ = ["main", "run_app"]


def __getattr__(name: str) -> Any:
    if name == "run_app":
        from ddos_detection.gui.main_window import run_app

        return run_app
    if name == "main":
        from ddos_detection.gui.app import main

        return main
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
