"""Detection service.

Wires a monitor to the traffic tracker and the detector, and owns the
alert log and the blocklist.  Web handlers call :meth:`snapshot`,
:meth:`overview`, :meth:`block` and friends; the monitor and the
analysis loop run in daemon threads started by :meth:`start`.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ddos_detection.config import Config
from ddos_detection.core.detector import DDoSDetector, Detection
from ddos_detection.core.monitor import (
    Monitor,
    MonitorError,
    create_monitor,
    infer_local_addresses,
    system_local_addresses,
)
from ddos_detection.core.traffic import GlobalFeatures, PacketEvent, SourceFeatures, TrafficTracker
from ddos_detection.utils.logger import get_logger
from ddos_detection.utils.validators import ValidationError, normalize_ip

logger = get_logger(__name__)


@dataclass(slots=True)
class BlocklistEntry:
    """One blocked source address."""

    ip: str
    reason: str
    blocked_at: float
    until: float | None  # None = blocked until removed
    automatic: bool
    hits: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "blocked_at": self.blocked_at,
            "until": self.until,
            "automatic": self.automatic,
            "hits": self.hits,
        }


class DetectionService:
    """Connects a traffic monitor to the tracker, detector and dashboard."""

    def __init__(
        self,
        config: Config,
        socketio: Any = None,
        local_addresses: Iterable[str] = (),
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """
        Args:
            config: Settings.
            socketio: Optional Socket.IO server; events are broadcast on it.
            local_addresses: Extra addresses of this host, on top of the ones
                found automatically and the ones from the configuration.
            clock: Time source; replaced in tests so timelines can be
                controlled.
        """
        self.config = config
        self.socketio = socketio
        self._clock = clock
        self.started_at = 0.0
        self.monitor: Monitor | None = None
        self.tracker = TrafficTracker(config, local_addresses)
        self.detector = DDoSDetector(config)

        self.alerts: deque[dict[str, Any]] = deque(maxlen=100)
        # Monotonic count of every alert ever raised (never reset, never
        # capped like ``alerts``); Prometheus counters need this.  Surfaced
        # as ``alerts_total`` in :meth:`overview`.
        self.alerts_total = 0
        self._listeners: list[Callable[[str, Any], None]] = []
        self._lock = threading.RLock()
        self._start_lock = threading.Lock()
        self._alert_last: dict[str, float] = {}
        self._blocklist: dict[str, BlocklistEntry] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Start monitoring and the analysis loop.

        Raises:
            MonitorError: If the configured monitoring mode cannot start.
        """
        with self._start_lock:
            if self.monitor is not None and self.monitor.alive:
                return
            # A previous analysis thread may still be running even though
            # its monitor died; stop and join it before spawning another,
            # or start() after a monitor failure leaks duplicate loops.
            if self._thread is not None and self._thread.is_alive():
                self._stop.set()
                self._thread.join(timeout=5.0)
            for address in system_local_addresses():
                self.tracker.add_local_network(address)
            self._add_capture_local_addresses()
            self.monitor = self._start_monitor()
            self.started_at = self._clock()
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._analysis_loop, name="analysis", daemon=True
            )
            self._thread.start()
            logger.info("Monitoring started (mode=%s)", self.monitor.mode)

    def _start_monitor(self) -> Monitor:
        """Build and start the configured monitor, falling back if needed."""
        mode = self.config.monitor_mode
        if mode != "auto":
            monitor = create_monitor(mode, self.config, self._on_event)
            monitor.start()
            return monitor
        try:
            monitor = create_monitor("capture", self.config, self._on_event)
            monitor.start()
            return monitor
        except MonitorError as exc:
            logger.warning("Packet capture unavailable (%s); using connection monitoring", exc)
            monitor = create_monitor("connections", self.config, self._on_event)
            monitor.start()
            return monitor

    def _add_capture_local_addresses(self) -> None:
        """Make replayed captures count as inbound traffic."""
        mode = self.config.monitor_mode
        if mode == "demo":
            from ddos_detection.core.sample_traffic import LOCAL_ADDRESS

            self.tracker.add_local_network(LOCAL_ADDRESS)
        elif mode == "pcap":
            for address in infer_local_addresses(self.config.pcap_file):
                self.tracker.add_local_network(address)

    def stop(self) -> None:
        """Stop the analysis loop and the monitor."""
        self._stop.set()
        if self.monitor is not None:
            self.monitor.stop()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        logger.info("Detection service stopped")

    # -- ingest -------------------------------------------------------------

    def _on_event(self, event: PacketEvent) -> None:
        # Use the service clock (wall clock in production, controllable in
        # tests) -- never the packet's own historical timestamp.
        self.tracker.record(event, now=self._clock())

    # -- analysis -----------------------------------------------------------

    def analyze(self, now: float | None = None) -> list[Detection]:
        """Run one detection pass over the current window.

        Returns the detections that were raised as alerts; sources that are
        already blocked are left out.
        """
        now = self._clock() if now is None else now
        sources, global_ = self.tracker.snapshot(now)
        detections = self.detector.evaluate(sources, global_, now)
        self.tracker.prune(now)
        handled: list[Detection] = []
        with self._lock:
            blocked = {
                detection
                for detection in detections
                if detection.ip is not None and self._entry_for(detection.ip, now) is not None
            }
        for detection in detections:
            if detection in blocked:
                continue  # already blocked; alerting again would be redundant
            # _handle_detection may suppress this one (alert cooldown); only
            # detections actually raised as alerts belong in the return value.
            if self._handle_detection(detection):
                handled.append(detection)
        with self._lock:
            self._prune_alert_last(now)
        return handled

    def _analysis_loop(self) -> None:
        interval = self.config.monitoring_interval
        while not self._stop.is_set():
            started = time.monotonic()
            now = self._clock()
            try:
                self.analyze(now)
                self._expire_blocks(now)
                self._emit("stats", self.dashboard_state(now))
            except Exception:
                logger.exception("Analysis tick failed")
            self._stop.wait(max(interval - (time.monotonic() - started), 0.05))
        logger.info("Analysis loop stopped")

    def _prune_alert_last(self, now: float) -> None:
        """Drop cooldown entries old enough to alert again (call under lock).

        Without this the dict grew by one entry per distinct source forever.
        """
        horizon = max(self.config.alert_cooldown, self.config.history_window)
        stale = [key for key, ts in self._alert_last.items() if now - ts >= horizon]
        for key in stale:
            del self._alert_last[key]

    def _handle_detection(self, detection: Detection) -> bool:
        """Record an alert unless on cooldown.  Returns True if raised."""
        key = f"{detection.scope}:{detection.ip or ''}"
        with self._lock:
            if detection.timestamp - self._alert_last.get(key, 0.0) < self.config.alert_cooldown:
                return False
            self._alert_last[key] = detection.timestamp
            alert = detection.to_dict()
            self.alerts.append(alert)
            self.alerts_total += 1
        logger.warning(
            "Detected %s %s (%.0f%% confidence): %s",
            detection.threat_level,
            detection.ip or "traffic",
            detection.confidence * 100,
            "; ".join(detection.reasons),
        )
        if self.config.auto_block and detection.ip is not None:
            entry = self.block(
                detection.ip,
                reason=f"automatic: {detection.threat_level} threat"
                f" at {detection.rate:.0f} events/s",
                automatic=True,
                now=detection.timestamp,
            )
            if entry is not None and entry.blocked_at == detection.timestamp:
                self._emit("ip_blocked", entry.to_dict())
        self._emit("detection", alert)
        return True

    # -- blocklist ----------------------------------------------------------

    def block(
        self,
        ip: str,
        reason: str = "",
        *,
        automatic: bool = False,
        duration: int | None = None,
        now: float | None = None,
    ) -> BlocklistEntry | None:
        """Add ``ip`` to the blocklist, or refresh an existing entry.

        Blocking records the address so the detector stops reporting it and
        the dashboard lists it; it does not install firewall rules.

        Args:
            ip: Address to block.  Local addresses are refused.
            reason: Free-form text shown in the dashboard.
            automatic: True when raised by the detector.
            duration: Seconds to keep the block.  By default automatic blocks
                last ``BLOCK_DURATION`` seconds and manual ones do not expire.
            now: Timestamp to use; defaults to the service clock.

        Returns:
            The entry, or ``None`` if ``ip`` is not a usable address.
        """
        now = self._clock() if now is None else now
        try:
            ip = normalize_ip(ip)
        except ValidationError:
            return None
        address = ipaddress.ip_address(ip)
        if self.tracker.is_local(ip) or address.is_loopback or address.is_unspecified:
            logger.warning("Refusing to block local address %s", ip)
            return None
        if duration is not None and duration < 0:
            # Was silently treated as "never expires" for direct callers;
            # the web layer already rejects negatives via parse_duration.
            raise ValidationError("Block duration must be >= 0 seconds")
        if duration is None:
            duration = self.config.block_duration if automatic else 0
        until = now + duration if duration > 0 else None
        with self._lock:
            entry = self._entry_for(ip, now)
            if entry is not None:
                entry.hits += 1
                if until is not None:
                    entry.until = until if entry.until is None else max(entry.until, until)
                return entry
            previous = self._blocklist.get(ip)
            entry = BlocklistEntry(
                ip, reason, now, until, automatic, hits=previous.hits + 1 if previous else 1
            )
            self._blocklist[ip] = entry
            self._prune_blocklist_locked(now)
        logger.warning("Blocked %s (%s)", ip, reason or "manual")
        return entry

    def _prune_blocklist_locked(self, now: float) -> None:
        """Bound blocklist growth (call under ``_lock``).

        Expired entries go first; if the list still exceeds ``max_sources``
        (the tracker's own cap), evict the oldest *automatic* entries --
        a flood's worth of throwaway sources must not grow this forever.
        Manual entries are only evicted if nothing automatic remains.
        """
        expired = [
            addr
            for addr, item in self._blocklist.items()
            if item.until is not None and item.until <= now
        ]
        for addr in expired:
            del self._blocklist[addr]
        excess = len(self._blocklist) - self.config.max_sources
        if excess <= 0:
            return
        oldest_first = sorted(self._blocklist.values(), key=lambda item: item.blocked_at)
        victims = [item for item in oldest_first if item.automatic]
        victims += [item for item in oldest_first if not item.automatic]
        for item in victims[:excess]:
            del self._blocklist[item.ip]
            logger.warning("Blocklist full: evicted oldest entry for %s", item.ip)

    def unblock(self, ip: str, now: float | None = None) -> BlocklistEntry | None:
        """Remove ``ip`` from the blocklist, returning the removed entry."""
        ip = normalize_ip(ip)
        with self._lock:
            entry = self._blocklist.pop(ip, None)
        if entry is not None:
            logger.info("Unblocked %s", ip)
            self._emit(
                "ip_unblocked", {"ip": ip, "timestamp": self._clock() if now is None else now}
            )
        return entry

    def is_blocked(self, ip: str, now: float | None = None) -> bool:
        """Return True if ``ip`` has an active blocklist entry."""
        now = self._clock() if now is None else now
        with self._lock:
            return self._entry_for(ip, now) is not None

    def _entry_for(self, ip: str, now: float) -> BlocklistEntry | None:
        """Return the active blocklist entry for ``ip`` (call under the lock)."""
        try:
            ip = normalize_ip(ip)
        except ValidationError:
            return None
        entry = self._blocklist.get(ip)
        if entry is not None and (entry.until is None or entry.until > now):
            return entry
        return None

    def blocklist(self, now: float | None = None) -> list[dict[str, Any]]:
        """Active blocklist entries, newest first."""
        now = self._clock() if now is None else now
        with self._lock:
            entries = [
                entry
                for entry in self._blocklist.values()
                if entry.until is None or entry.until > now
            ]
        entries.sort(key=lambda entry: entry.blocked_at, reverse=True)
        return [entry.to_dict() for entry in entries]

    def _expire_blocks(self, now: float | None = None) -> None:
        """Drop blocklist entries whose duration has passed."""
        now = self._clock() if now is None else now
        expired: list[str] = []
        with self._lock:
            for ip, entry in list(self._blocklist.items()):
                if entry.until is not None and entry.until <= now:
                    del self._blocklist[ip]
                    expired.append(ip)
        for ip in expired:
            logger.info("Block for %s expired", ip)
            self._emit("ip_unblocked", {"ip": ip, "timestamp": now, "expired": True})

    # -- queries ------------------------------------------------------------

    @property
    def mode(self) -> str:
        return self.monitor.mode if self.monitor is not None else "idle"

    @property
    def monitor_error(self) -> str | None:
        return self.monitor.error if self.monitor is not None else None

    def snapshot(self, now: float | None = None) -> tuple[list[SourceFeatures], GlobalFeatures]:
        return self.tracker.snapshot(now)

    def traffic_history(self, seconds: int | None = None) -> list[dict[str, int]]:
        return self.tracker.history(seconds)

    def detector_statistics(self) -> dict[str, Any]:
        return self.detector.statistics()

    def blocked_addresses(self, now: float | None = None) -> set[str]:
        """Set of currently blocked addresses (one lock pass, not per-IP calls)."""
        return {entry["ip"] for entry in self.blocklist(now)}

    def overview_and_sources(
        self, now: float | None = None
    ) -> tuple[dict[str, Any], list[SourceFeatures]]:
        """``(overview, sources)`` from a *single* tracker snapshot.

        Callers that poll both (the GUI) used to snapshot twice and could
        render cards and table from different instants.
        """
        now = self._clock() if now is None else now
        sources, global_ = self.tracker.snapshot(now)
        total_events, total_bytes, outbound, ignored, protocols = self.tracker.counters()
        overview = {
            "timestamp": now,
            "mode": self.mode,
            "monitor_error": self.monitor_error,
            "uptime": max(now - self.started_at, 0.0) if self.started_at else 0.0,
            "active_sources": len(sources),
            "unsolicited_sources": global_.unsolicited_sources,
            "total_events": total_events,
            "total_bytes": total_bytes,
            "outbound_events": outbound,
            "ignored_events": ignored,
            "protocols": protocols,
            "global": {
                "events": global_.events,
                "rate": round(global_.rate, 2),
                "unsolicited_events": global_.unsolicited_events,
                "unsolicited_rate": round(global_.unsolicited_rate, 2),
                "unsolicited_sources": global_.unsolicited_sources,
                "syn_ratio": round(global_.syn_ratio, 3),
            },
            "blocked_count": len(self.blocklist(now)),
            "alerts_count": len(self.alerts),
            "alerts_total": self.alerts_total,
            "detector": self.detector.statistics(),
        }
        return overview, sources

    def overview(self, now: float | None = None) -> dict[str, Any]:
        """Aggregate state for the status endpoint and dashboard header."""
        overview, _sources = self.overview_and_sources(now)
        return overview

    def dashboard_state(self, now: float | None = None) -> dict[str, Any]:
        """Everything the dashboard needs for one update tick."""
        return {"overview": self.overview(now), "history": self.traffic_history(60)}

    def reset(self) -> None:
        """Clear counters and alerts; the blocklist is kept."""
        self.tracker.reset()
        with self._lock:
            self.alerts.clear()
            self._alert_last.clear()
        logger.info("Traffic counters and alerts cleared")

    def recent_alerts(self) -> list[dict[str, Any]]:
        """Copy of the alert log, oldest first (safe to call from any thread)."""
        with self._lock:
            return list(self.alerts)

    # -- listeners / sockets --------------------------------------------------

    def add_event_listener(self, listener: Callable[[str, Any], None]) -> None:
        """Register ``listener(event, payload)`` for service events.

        Events are ``detection``, ``ip_blocked``, ``ip_unblocked`` and
        ``stats`` -- the same names broadcast on Socket.IO.  Listeners run
        on the analysis thread (or the thread calling block/unblock), so UI
        listeners must marshal work back to their own thread (e.g. with a
        Qt signal).  Listener exceptions are swallowed and logged.
        """
        with self._lock:
            if listener not in self._listeners:
                self._listeners.append(listener)

    def remove_event_listener(self, listener: Callable[[str, Any], None]) -> None:
        """Unregister a listener added with :meth:`add_event_listener`."""
        with self._lock:
            # ``is`` fails for bound methods (a fresh object per attribute
            # access), so also match by equality.
            self._listeners = [
                item for item in self._listeners if not (item is listener or item == listener)
            ]

    def _emit(self, event: str, payload: Any) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(event, payload)
            except Exception:  # pragma: no cover - a bad listener must not kill analysis
                logger.debug("Event listener failed on %s", event, exc_info=True)
        if self.socketio is None:
            return
        try:
            self.socketio.emit(event, payload)
        except Exception:  # pragma: no cover - client notifications only
            logger.debug("Could not emit %s", event, exc_info=True)
