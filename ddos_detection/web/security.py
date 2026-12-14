"""Request guards and security headers for the dashboard.

Two guards run before every Flask route:

* **Host check** - requests whose ``Host`` header does not name this
  machine are rejected, which blocks DNS-rebinding pages from reaching the
  API.  Set ``ALLOWED_HOSTS`` to override the default (this machine's
  addresses and localhost), or ``ALLOWED_HOSTS=*`` to disable the check.
* **Origin check** - state-changing requests carrying a foreign ``Origin``
  header are rejected, which stops other web pages from driving the API.
  Requests without an ``Origin`` header (curl, monitoring tools) pass.
"""

from __future__ import annotations

import socket
import threading
import time

from flask import abort, request

from ddos_detection.config import Config
from ddos_detection.utils.logger import get_logger

logger = get_logger(__name__)

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_CACHE_TTL = 60.0


def bare_host(header_value: str | None) -> str:
    """Return the host part of a ``Host`` header (no brackets, no port)."""
    value = (header_value or "").strip().lower()
    if value.startswith("["):
        return value[1:].split("]", 1)[0]
    if value.count(":") == 1:
        return value.rsplit(":", 1)[0]
    return value


class HostAllowlist:
    """Host names accepted in the ``Host`` header.

    Three states: ``ALLOWED_HOSTS=*`` disables the check, an explicit list
    is used as-is, and an empty list defaults to this machine's addresses
    and localhost.
    """

    def __init__(self, config: Config) -> None:
        self.config = config
        hosts = config.allowed_hosts
        self.disabled = "*" in hosts
        self._custom: set[str] | None = (
            {name.lower() for name in hosts} if hosts and not self.disabled else None
        )
        self._cached: set[str] | None = None
        self._cached_at = 0.0
        self._lock = threading.Lock()

    def names(self) -> set[str]:
        """Return the accepted host names (cached for one minute)."""
        if self.disabled:
            return set(_LOCAL_NAMES)
        if self._custom is not None:
            return self._custom
        now = time.monotonic()
        with self._lock:
            if self._cached is not None and now - self._cached_at < _CACHE_TTL:
                return self._cached
        from ddos_detection.core.monitor import system_local_addresses

        names = set(_LOCAL_NAMES) | {self.config.web_host.lower(), socket.gethostname().lower()}
        names |= {address.lower() for address in system_local_addresses()}
        with self._lock:
            self._cached, self._cached_at = names, now
        return names


def _origin_host(name: str) -> str:
    """Bracket bare IPv6 literals so origins look like ``http://[::1]:5000``."""
    if ":" in name and not name.startswith("["):
        return f"[{name}]"
    return name


def allowed_origins(config: Config, allowlist: HostAllowlist) -> list[str] | str:
    """Origins allowed to call the API and open the WebSocket."""
    if allowlist.disabled:
        return "*"
    origins: set[str] = set(config.cors_origins)
    for name in allowlist.names():
        host = _origin_host(name)
        origins.add(f"http://{host}:{config.web_port}")
        origins.add(f"https://{host}:{config.web_port}")
        origins.add(f"http://{host}")  # default port is omitted in Origin
        origins.add(f"https://{host}")
    return sorted(origins)


def register_security(app, config: Config) -> list[str] | str:
    """Attach guards and headers to ``app``; return allowed origins."""
    allowlist = HostAllowlist(config)

    @app.before_request
    def _guard():
        host_header = request.host or ""
        if not allowlist.disabled and bare_host(host_header) not in allowlist.names():
            logger.warning("Rejected request with unexpected Host header %r", host_header)
            abort(400, description="Unexpected Host header")
        if request.method in _UNSAFE_METHODS:
            origin = request.headers.get("Origin")
            if origin:
                permitted = allowed_origins(config, allowlist)
                if permitted != "*" and origin not in permitted:
                    logger.warning(
                        "Rejected %s %s from foreign origin %r",
                        request.method,
                        request.path,
                        origin,
                    )
                    abort(403, description="Cross-origin request rejected")
        return None

    @app.after_request
    def _headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    return allowed_origins(config, allowlist)
