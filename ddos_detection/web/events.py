"""Socket.IO event handlers.

The dashboard connects and immediately receives a ``state`` event with the
current overview and traffic history.  Afterwards the service broadcasts
``stats`` (every analysis tick), ``detection``, ``ip_blocked`` and
``ip_unblocked`` events to all clients.
"""

from __future__ import annotations

from typing import Any

from flask import request
from flask_socketio import emit

from ddos_detection.core.service import DetectionService
from ddos_detection.utils.logger import get_logger

logger = get_logger(__name__)


def register_events(socketio: Any, service: DetectionService) -> None:
    """Attach dashboard event handlers to ``socketio``."""

    @socketio.on("connect")
    def on_connect() -> None:
        logger.info("Dashboard client %s connected", request.sid)
        emit("state", service.dashboard_state())

    @socketio.on("disconnect")
    def on_disconnect() -> None:
        logger.info("Dashboard client %s disconnected", request.sid)

    @socketio.on("refresh")
    def on_refresh() -> None:
        emit("state", service.dashboard_state())
