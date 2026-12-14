"""Logging configuration for the ``ddos_detection`` logger tree."""

from __future__ import annotations

import copy
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import TextIO

ROOT_NAME = "ddos_detection"

_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
_DATEFMT = "%Y-%m-%d %H:%M:%S"
_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
_COLORS = {
    "DEBUG": "\033[36m",
    "INFO": "\033[32m",
    "WARNING": "\033[33m",
    "ERROR": "\033[31m",
    "CRITICAL": "\033[35m",
}
_RESET = "\033[0m"


class ConsoleFormatter(logging.Formatter):
    """Formatter that colours the level name on terminals."""

    def __init__(self, *, use_color: bool) -> None:
        super().__init__(_FORMAT, datefmt=_DATEFMT)
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        if self.use_color:
            # Colour a copy so file handlers attached to the same logger are
            # not polluted with escape codes.
            record = copy.copy(record)
            record.levelname = f"{_COLORS.get(record.levelname, '')}{record.levelname}{_RESET}"
        return super().format(record)


def _enable_windows_ansi() -> None:
    """Turn on escape-code processing for legacy Windows consoles."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(
                handle, mode.value | 0x0004
            )  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:  # pragma: no cover - best effort only
        pass


def setup_logging(
    level: str = "INFO",
    log_file: Path | str | None = None,
    *,
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure the ``ddos_detection`` logger hierarchy and return it.

    Args:
        level: Minimum level to emit.
        log_file: Optional path for a rotating log file (5 MB x 3 backups).
        stream: Console stream, defaults to ``sys.stdout``.

    Calling this again replaces the existing handlers, so it is safe to call
    more than once.
    """
    logger = logging.getLogger(ROOT_NAME)
    logger.setLevel(_LEVELS.get(level.upper(), logging.INFO))
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    console_stream = stream if stream is not None else sys.stdout
    use_color = hasattr(console_stream, "isatty") and console_stream.isatty()
    if use_color:
        _enable_windows_ansi()
    console = logging.StreamHandler(console_stream)
    console.setFormatter(ConsoleFormatter(use_color=use_color))
    logger.addHandler(console)

    if log_file is not None:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(logging.Formatter(_FORMAT, datefmt=_DATEFMT))
        logger.addHandler(file_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger of the ``ddos_detection`` tree.

    Args:
        name: Usually ``__name__``.  A fully qualified module name such as
            ``ddos_detection.web.app`` is used as-is (taking only the last
            component would make unrelated modules such as ``web.app`` and
            ``gui.app`` share one logger); a bare name is placed under the
            ``ddos_detection`` root.
    """
    if name == ROOT_NAME or name.startswith(f"{ROOT_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{ROOT_NAME}.{name}")
