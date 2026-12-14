"""Flask application factory and REST API."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, jsonify, make_response, render_template, request
from flask_socketio import SocketIO

from ddos_detection import __version__
from ddos_detection.config import Config
from ddos_detection.core.service import DetectionService
from ddos_detection.utils.logger import get_logger
from ddos_detection.utils.validators import ValidationError, normalize_ip, parse_duration
from ddos_detection.web.events import register_events
from ddos_detection.web.security import register_security

logger = get_logger(__name__)


class Metrics:
    """Prometheus metrics, refreshed on scrape."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        if not enabled:
            return
        from prometheus_client import CollectorRegistry, Counter, Gauge

        self.registry = CollectorRegistry()
        self._events_total = Counter(
            "ddos_events_total", "Events recorded since startup", registry=self.registry
        )
        self._outbound_total = Counter(
            "ddos_outbound_events_total",
            "Outbound events recorded since startup",
            registry=self.registry,
        )
        self._detections_total = Counter(
            "ddos_detections_total", "Detections raised since startup", registry=self.registry
        )
        self._sources = Gauge(
            "ddos_active_sources", "Sources active in the current window", registry=self.registry
        )
        self._unsolicited_rate = Gauge(
            "ddos_unsolicited_events_per_second",
            "Unsolicited events per second",
            registry=self.registry,
        )
        self._blocked = Gauge(
            "ddos_blocked_sources", "Currently blocked sources", registry=self.registry
        )
        self._last: dict[str, int] = {}
        # Concurrent scrapes must not both count the same delta.
        self._lock = threading.Lock()

    def update(self, service: DetectionService) -> Response | None:
        if not self.enabled:
            return None
        from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

        overview = service.overview()
        total, outbound = overview["total_events"], overview["outbound_events"]
        # alerts_total is monotonic; alerts_count (log length) drops on
        # reset/cap and would corrupt the delta.
        alerts_total = overview.get("alerts_total", overview["alerts_count"])
        with self._lock:
            self._events_total.inc(max(total - self._last.get("events", total), 0))
            self._outbound_total.inc(max(outbound - self._last.get("outbound", outbound), 0))
            self._detections_total.inc(max(alerts_total - self._last.get("alerts", 0), 0))
            self._last = {"events": total, "outbound": outbound, "alerts": alerts_total}
            self._sources.set(overview["active_sources"])
            self._unsolicited_rate.set(overview["global"]["unsolicited_rate"])
            self._blocked.set(overview["blocked_count"])
            return Response(generate_latest(self.registry), mimetype=CONTENT_TYPE_LATEST)


def create_app(
    config: Config | None = None,
    *,
    service: DetectionService | None = None,
    start_service: bool = True,
) -> tuple[Flask, SocketIO, DetectionService]:
    """Create the dashboard application.

    Args:
        config: Settings; built from the environment when omitted.
        service: Detection service to attach; created when omitted.
        start_service: Start monitoring immediately (pass ``False`` in tests).

    Returns:
        The ``(app, socketio, service)`` triple.
    """
    config = config or Config.from_env()
    service = service or DetectionService(config)

    web_dir = Path(__file__).resolve().parent
    app = Flask(
        "ddos_detection",
        template_folder=str(web_dir / "templates"),
        static_folder=str(web_dir / "static"),
    )
    app.config["DDOS_CONFIG"] = config
    # Honour SECRET_KEY: without this the generated/loaded key was dead config.
    app.config["SECRET_KEY"] = config.secret_key
    app.json.sort_keys = False

    allowed_origins = register_security(app, config)

    socketio = SocketIO(
        app,
        cors_allowed_origins=allowed_origins,
        async_mode="threading",
        logger=False,
        engineio_logger=False,
        ping_interval=25,
        ping_timeout=60,
    )
    # The service broadcasts detections, blocklist changes and stats on it.
    service.socketio = socketio
    register_events(socketio, service)
    metrics = Metrics(config.enable_prometheus)

    _register_routes(app, service, metrics)

    if start_service:
        service.start()
    return app, socketio, service


def _register_routes(app: Flask, service: DetectionService, metrics: Metrics) -> None:
    @app.route("/")
    def index() -> str:
        return render_template("index.html", version=__version__, mode=service.mode)

    @app.route("/api/status")
    def status() -> Any:
        overview = service.overview()
        overview["version"] = __version__
        return jsonify(overview)

    @app.route("/api/connections")
    def connections() -> Any:
        sources, _ = service.snapshot()
        return jsonify(
            {
                "sources": [
                    {
                        "ip": source.ip,
                        "events": source.events,
                        "rate": round(source.rate, 2),
                        "unsolicited_rate": round(source.unsolicited_rate, 2),
                        "bytes": source.bytes,
                        "avg_size": round(source.avg_size, 1),
                        "unique_ports": source.unique_ports,
                        "peak_rate": source.peak_rate,
                        "syn_ratio": round(source.syn_ratio, 3),
                        "peer": source.peer,
                        "blocked": service.is_blocked(source.ip),
                        "total_events": source.total_events,
                        "total_bytes": source.total_bytes,
                        "first_seen": source.first_seen,
                        "last_seen": source.last_seen,
                    }
                    for source in sources
                ]
            }
        )

    @app.route("/api/history")
    def history() -> Any:
        seconds = parse_duration(
            request.args.get("seconds", ""), default=service.config.history_window
        )
        return jsonify(
            {"history": service.traffic_history(seconds or service.config.history_window)}
        )

    @app.route("/api/detections")
    def detections() -> Any:
        return jsonify({"detections": service.recent_alerts()})

    @app.route("/api/blocked")
    def blocked() -> Any:
        return jsonify({"blocked": service.blocklist()})

    @app.route("/api/block", methods=["POST"])
    def block() -> Any:
        payload = request.get_json(silent=True) or {}
        ip = payload.get("ip")
        if ip is None:
            abort(400, description="Request body must include an 'ip' field")
        # Validate first so the error says *why*: bad syntax vs. an address
        # the service refuses to block (this host, loopback, unspecified).
        ip = normalize_ip(ip)
        entry = service.block(
            ip,
            reason=str(payload.get("reason", "manual"))[:200],
            duration=parse_duration(payload.get("duration"), default=0),
        )
        if entry is None:
            raise ValidationError(f"{ip!r} cannot be blocked (local or loopback address)")
        return jsonify(entry.to_dict())

    @app.route("/api/unblock", methods=["POST"])
    def unblock() -> Any:
        payload = request.get_json(silent=True) or {}
        if not payload.get("ip"):
            abort(400, description="Request body must include an 'ip' field")
        ip = normalize_ip(payload["ip"])
        entry = service.unblock(ip)
        # ``entry`` is None when the address was not blocked; report the
        # requested address instead of dereferencing None (was a 500).
        return jsonify({"ip": ip, "removed": entry is not None})

    @app.route("/api/reset", methods=["POST"])
    def reset() -> Any:
        service.reset()
        return jsonify(service.overview())

    @app.route("/metrics")
    def prometheus_metrics() -> Response:
        response = metrics.update(service)
        if response is None:
            abort(404, description="Prometheus metrics are disabled")
        return response

    @app.route("/api/health")
    def health() -> Any:
        """Health check endpoint for load balancers and monitoring."""
        overview = service.overview()
        monitor_healthy = service.monitor is not None and service.monitor.alive
        detector_stats = service.detector_statistics()

        status = "degraded" if not monitor_healthy or service.monitor_error else "healthy"

        # 503 when degraded so load balancers / HTTP health checks that key
        # on the status code don't treat a dead monitor as healthy.  (The
        # Docker HEALTHCHECK deliberately probes /api/status, which stays 200.)
        body = {
            "status": status,
            "monitor": {
                "mode": service.mode,
                "healthy": monitor_healthy,
                "error": service.monitor_error,
            },
            "detector": {
                "ready": detector_stats["baseline_ready"],
                "ml_enabled": detector_stats["ml_enabled"],
                "ml_trained": detector_stats["ml_trained"],
            },
            "uptime": overview["uptime"],
            "version": __version__,
        }
        return jsonify(body), 200 if status == "healthy" else 503

    @app.route("/api/export/detections")
    def export_detections() -> Any:
        """Export detections as JSON for external analysis."""
        data = {
            "exported_at": time.time(),
            "detections": service.recent_alerts(),
        }

        response = make_response(json.dumps(data, indent=2))
        response.headers["Content-Type"] = "application/json"
        response.headers["Content-Disposition"] = "attachment; filename=ddos-detections.json"
        return response

    @app.route("/api/export/traffic")
    def export_traffic() -> Any:
        """Export traffic history as JSON for external analysis."""
        seconds = parse_duration(
            request.args.get("seconds", ""), default=service.config.history_window
        )

        data = {
            "exported_at": time.time(),
            "window_seconds": seconds or service.config.history_window,
            "history": service.traffic_history(seconds or service.config.history_window),
        }

        response = make_response(json.dumps(data, indent=2))
        response.headers["Content-Type"] = "application/json"
        response.headers["Content-Disposition"] = "attachment; filename=ddos-traffic.json"
        return response

    @app.errorhandler(ValidationError)
    def _invalid(_error: ValidationError) -> Any:
        return jsonify(error=str(_error)), 400

    @app.errorhandler(400)
    def _bad_request(error: Any) -> Any:
        return jsonify(error=error.description), 400

    @app.errorhandler(403)
    def _forbidden(error: Any) -> Any:
        return jsonify(error=error.description), 403

    @app.errorhandler(404)
    def _not_found(error: Any) -> Any:
        if request.path.startswith(("/api/", "/metrics")):
            return jsonify(error=error.description), 404
        return error

    @app.errorhandler(500)
    def _server_error(error: Any) -> Any:
        logger.exception("Unhandled error on %s %s", request.method, request.path)
        return jsonify(error="Internal server error"), 500
