"""Application configuration.

Every setting can be overridden with an environment variable (``WEB_PORT=8080``,
``AUTO_BLOCK=true`` ...).  A ``.env`` file in the working directory is loaded
automatically when ``python-dotenv`` is installed.
"""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Directory containing the package; runtime data (logs) lives next to it.
BASE_DIR = Path(__file__).resolve().parent.parent

MONITOR_MODES = ("auto", "capture", "connections", "pcap", "demo")
TRAFFIC_DIRECTIONS = ("inbound", "all")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

_ORIGIN_RE = re.compile(r"^https?://[^/\s]+$")


class ConfigError(ValueError):
    """Raised when one or more settings have invalid values."""


def _bool(value: str) -> bool:
    text = value.strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"expected true or false, got {value!r}")


def _list(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _load_dotenv() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:  # python-dotenv is optional
        return
    load_dotenv()


def _is_network(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


@dataclass
class Config:
    """Runtime settings.  Build instances with :meth:`from_env`."""

    # --- Web interface -----------------------------------------------------
    web_host: str = "127.0.0.1"
    web_port: int = 5000
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    # Host names accepted in the Host header.  Empty means "derived from
    # web_host" (see web.security.default_allowed_hosts).
    allowed_hosts: tuple[str, ...] = ()
    # Extra origins allowed to call the API and open the WebSocket.
    cors_origins: tuple[str, ...] = ()

    # --- Monitoring --------------------------------------------------------
    # auto: packet capture when possible, connection monitoring otherwise.
    monitor_mode: str = "auto"
    interface: str = ""
    capture_filter: str = "ip or ip6"
    # inbound: only traffic addressed to this host.  all: everything whose
    # source is not this host.
    traffic_direction: str = "inbound"
    ignore_private_sources: bool = False
    # Extra addresses or networks treated as "this host" (useful for pcaps).
    local_addresses: tuple[str, ...] = ()
    monitoring_interval: float = 1.0
    pcap_file: str = ""
    pcap_speed: float = 1.0
    pcap_loop: bool = False

    # --- Detection ---------------------------------------------------------
    time_window: int = 10
    history_window: int = 60
    # Events per second from one source before it is reported.
    rate_threshold: float = 100.0
    # A source is also reported when it exceeds median_rate * outlier_factor.
    outlier_factor: float = 10.0
    global_rate_threshold: float = 2000.0
    global_rate_multiplier: float = 5.0
    global_source_threshold: int = 250
    ml_enabled: bool = True
    alert_cooldown: int = 60
    auto_block: bool = False
    # Seconds an automatic block lasts (0 = until removed).
    block_duration: int = 300
    max_sources: int = 10000

    # --- Logging and metrics ----------------------------------------------
    log_level: str = "INFO"
    log_file: Path = BASE_DIR / "logs" / "ddos_detection.log"
    log_to_file: bool = True
    enable_prometheus: bool = True

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        load_dotenv_file: bool = True,
    ) -> Config:
        """Build a configuration from environment variables.

        Args:
            environ: Mapping to read from.  Defaults to ``os.environ``.
            load_dotenv_file: Load ``.env`` before reading ``os.environ``.

        Raises:
            ConfigError: If any value cannot be parsed or is out of range.
        """
        if environ is None:
            if load_dotenv_file:
                _load_dotenv()
            environ = os.environ

        errors: list[str] = []
        values: dict[str, Any] = {}
        for name, convert in _ENV_VARS.items():
            raw = environ.get(name)
            if raw is None or raw.strip() == "":
                continue
            try:
                values[name.lower()] = convert(raw.strip())
            except ValueError as exc:
                errors.append(f"{name}: {exc}")
        if errors:
            raise ConfigError("Invalid configuration:\n  " + "\n  ".join(errors))

        config = cls(**values)
        config.validate()
        return config

    def validate(self) -> None:
        """Check every field, raising :class:`ConfigError` with all problems."""
        errors: list[str] = []

        def check(condition: bool, message: str) -> None:
            if not condition:
                errors.append(message)

        check(1 <= self.web_port <= 65535, f"WEB_PORT must be 1-65535, got {self.web_port}")
        check(self.monitor_mode in MONITOR_MODES, f"MONITOR_MODE must be one of {MONITOR_MODES}")
        check(
            self.monitor_mode != "pcap" or Path(self.pcap_file).is_file(),
            "PCAP_FILE must point to an existing capture when MONITOR_MODE=pcap",
        )
        check(
            self.traffic_direction in TRAFFIC_DIRECTIONS,
            f"TRAFFIC_DIRECTION must be one of {TRAFFIC_DIRECTIONS}",
        )
        check(
            0 < self.monitoring_interval <= 60,
            f"MONITORING_INTERVAL must be in (0, 60], got {self.monitoring_interval}",
        )
        check(self.pcap_speed >= 0, f"PCAP_SPEED must be >= 0, got {self.pcap_speed}")
        check(
            1 <= self.time_window <= self.history_window <= 86400,
            "1 <= TIME_WINDOW <= HISTORY_WINDOW <= 86400 must hold",  # TIME_WINDOW, HISTORY_WINDOW
        )
        check(self.rate_threshold > 0, f"RATE_THRESHOLD must be > 0, got {self.rate_threshold}")
        check(self.outlier_factor >= 1, f"OUTLIER_FACTOR must be >= 1, got {self.outlier_factor}")
        check(
            self.global_rate_threshold > 0,
            f"GLOBAL_RATE_THRESHOLD must be > 0, got {self.global_rate_threshold}",
        )
        check(
            self.global_rate_multiplier >= 1,
            f"GLOBAL_RATE_MULTIPLIER must be >= 1, got {self.global_rate_multiplier}",
        )
        check(
            self.global_source_threshold >= 1,
            f"GLOBAL_SOURCE_THRESHOLD must be >= 1, got {self.global_source_threshold}",
        )
        check(self.alert_cooldown >= 0, f"ALERT_COOLDOWN must be >= 0, got {self.alert_cooldown}")
        check(self.block_duration >= 0, f"BLOCK_DURATION must be >= 0, got {self.block_duration}")
        check(self.max_sources >= 10, f"MAX_SOURCES must be >= 10, got {self.max_sources}")
        check(self.log_level.upper() in LOG_LEVELS, f"LOG_LEVEL must be one of {LOG_LEVELS}")
        for origin in self.cors_origins:
            check(
                _ORIGIN_RE.match(origin) is not None,
                f"CORS_ORIGINS entry {origin!r} is not an origin",
            )
        for host in self.allowed_hosts:
            check(
                "://" not in host and "/" not in host,
                f"ALLOWED_HOSTS entry {host!r} is not a host name",
            )
        for entry in self.local_addresses:
            check(
                _is_network(entry), f"LOCAL_ADDRESSES entry {entry!r} is not an address or network"
            )

        if errors:
            raise ConfigError("Invalid configuration:\n  " + "\n  ".join(errors))


# Environment variable -> converter.  ``tests/test_config.py`` checks that
# this table and the fields of Config stay in sync.
_ENV_VARS: dict[str, Callable[[str], Any]] = {
    "WEB_HOST": str,
    "WEB_PORT": int,
    "SECRET_KEY": str,
    "ALLOWED_HOSTS": _list,
    "CORS_ORIGINS": _list,
    "MONITOR_MODE": str,
    "INTERFACE": str,
    "CAPTURE_FILTER": str,
    "TRAFFIC_DIRECTION": str,
    "IGNORE_PRIVATE_SOURCES": _bool,
    "LOCAL_ADDRESSES": _list,
    "MONITORING_INTERVAL": float,
    "PCAP_FILE": str,
    "PCAP_SPEED": float,
    "PCAP_LOOP": _bool,
    "TIME_WINDOW": int,
    "HISTORY_WINDOW": int,
    "RATE_THRESHOLD": float,
    "OUTLIER_FACTOR": float,
    "GLOBAL_RATE_THRESHOLD": float,
    "GLOBAL_RATE_MULTIPLIER": float,
    "GLOBAL_SOURCE_THRESHOLD": int,
    "ML_ENABLED": _bool,
    "ALERT_COOLDOWN": int,
    "AUTO_BLOCK": _bool,
    "BLOCK_DURATION": int,
    "MAX_SOURCES": int,
    "LOG_LEVEL": str,
    "LOG_FILE": _path,
    "LOG_TO_FILE": _bool,
    "ENABLE_PROMETHEUS": _bool,
}
