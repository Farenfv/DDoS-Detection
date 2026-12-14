"""Network monitoring back ends.

Every monitor turns what it observes into :class:`~ddos_detection.core.traffic.PacketEvent`
objects and hands them to a callback:

=========================  =====================================================
``PacketCaptureMonitor``   live capture with scapy (needs Npcap/libpcap and
                           elevated privileges)
``ConnectionMonitor``      established TCP connections from psutil; needs no
                           privileges on Windows and Linux
``PcapReplayMonitor``      replays a capture file at its recorded pace
``DemoMonitor``            replays a generated capture in a loop
=========================  =====================================================
"""

from __future__ import annotations

import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from ddos_detection.config import MONITOR_MODES, Config
from ddos_detection.core.traffic import PacketEvent
from ddos_detection.utils.logger import get_logger

logger = get_logger(__name__)

EventCallback = Callable[[PacketEvent], None]

# Give up on a back end after this many consecutive failures.
MAX_FAILURES = 5
_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


class MonitorError(RuntimeError):
    """Raised when a monitor cannot be started."""


class Monitor:
    """Runs ``_run`` in a daemon thread until :meth:`stop` is called."""

    mode = "idle"

    def __init__(self, on_event: EventCallback) -> None:
        self._on_event = on_event
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.error: str | None = None

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start the monitor thread.

        Raises:
            MonitorError: If the back end is not usable on this system.
        """
        if self.alive:
            return
        self._stop.clear()
        self.error = None
        self._thread = threading.Thread(
            target=self._guarded_run, name=f"monitor-{self.mode}", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Ask the monitor to stop and wait for its thread."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def _guarded_run(self) -> None:
        try:
            self._run()
        except MonitorError as exc:
            self.error = str(exc)
            logger.error("%s", exc)
        except Exception as exc:  # pragma: no cover - defensive
            self.error = f"{type(exc).__name__}: {exc}"
            logger.exception("%s monitor stopped unexpectedly", self.mode)
        else:
            logger.info("%s monitor stopped", self.mode)

    def _run(self) -> None:
        raise NotImplementedError


def packet_to_event(packet: object) -> PacketEvent | None:
    """Convert a scapy packet into a :class:`PacketEvent` (None if not IP)."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if IP in packet:
        layer = packet[IP]
        number = int(layer.proto)
    elif IPv6 in packet:
        layer = packet[IPv6]
        number = int(layer.nh)
    else:
        return None

    protocol = _PROTOCOLS.get(number, str(number))
    src_port = dst_port = 0
    flags = ""
    if TCP in packet:
        tcp = packet[TCP]
        src_port, dst_port, flags, protocol = int(tcp.sport), int(tcp.dport), str(tcp.flags), "TCP"
    elif UDP in packet:
        udp = packet[UDP]
        src_port, dst_port, protocol = int(udp.sport), int(udp.dport), "UDP"

    return PacketEvent(
        src_ip=str(layer.src),
        dst_ip=str(layer.dst),
        src_port=src_port,
        dst_port=dst_port,
        size=len(packet),
        protocol=protocol,
        flags=flags,
        timestamp=float(packet.time),
    )


def _quiet_scapy() -> None:
    """Keep scapy's own warnings out of the console; failures are reported by us."""
    logging.getLogger("scapy").setLevel(logging.ERROR)
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)


class PacketCaptureMonitor(Monitor):
    """Live packet capture through scapy."""

    mode = "capture"
    # sniff() returns after this many seconds even when idle, so the monitor
    # can notice a stop request.
    SLICE_SECONDS = 1.0
    STARTUP_TIMEOUT = 20.0

    def __init__(self, config: Config, on_event: EventCallback) -> None:
        super().__init__(on_event)
        self.config = config
        self._attempted = threading.Event()
        self.packets_seen = 0

    def start(self) -> None:
        """Start capturing and wait for the first capture attempt.

        Raises:
            MonitorError: If scapy is missing or the first capture fails.
        """
        if self.alive:
            return
        try:
            import scapy  # noqa: F401
        except ImportError as exc:
            raise MonitorError(f"scapy is not installed: {exc}") from exc
        self._attempted.clear()
        super().start()
        self._attempted.wait(self.STARTUP_TIMEOUT)
        if self.error is not None:
            self.stop()
            raise MonitorError(self.error)
        if not self._attempted.is_set():
            # Thread hung before its first success/failure: that is a failed
            # start, not a running capture.
            self.stop()
            raise MonitorError(f"Packet capture did not start within {self.STARTUP_TIMEOUT:.0f}s")

    def _run(self) -> None:
        from scapy.all import sniff

        _quiet_scapy()
        failures = 0
        while not self._stop.is_set():
            try:
                sniff(
                    prn=self._handle,
                    store=False,
                    filter=self.config.capture_filter or None,
                    iface=self.config.interface or None,
                    timeout=self.SLICE_SECONDS,
                    stop_filter=lambda _packet: self._stop.is_set(),
                )
            except Exception as exc:
                failures += 1
                self.error = f"{type(exc).__name__}: {exc}"
                if failures == 1:
                    logger.warning("Packet capture failed: %s", exc)
                self._attempted.set()
                if failures >= MAX_FAILURES:
                    raise MonitorError(f"Packet capture keeps failing, giving up: {exc}") from exc
                self._stop.wait(2.0)
                continue
            failures = 0
            self.error = None
            self._attempted.set()

    def _handle(self, packet: object) -> None:
        if self._stop.is_set():
            return
        event = packet_to_event(packet)
        if event is not None:
            self.packets_seen += 1
            self._on_event(event)


class ConnectionMonitor(Monitor):
    """Polls established TCP connections with psutil.

    Each established connection counts as one event per poll, so an event
    rate equals the number of connections a remote host holds.  In
    ``inbound`` mode only connections to listening ports are counted.
    """

    mode = "connections"

    def __init__(
        self,
        config: Config,
        on_event: EventCallback,
        connection_source: Callable[[], Iterable[object]] | None = None,
    ) -> None:
        super().__init__(on_event)
        self.config = config
        self._connections = connection_source or _system_connections
        self.polls = 0

    def poll(self, now: float | None = None) -> list[PacketEvent]:
        """Return one event per established inbound connection."""
        import psutil

        now = time.time() if now is None else now
        connections = list(self._connections())
        inbound_only = self.config.traffic_direction == "inbound"
        listening = _listening_ports(connections) if inbound_only else set()

        events: list[PacketEvent] = []
        for conn in connections:
            if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr or not conn.laddr:
                continue
            if inbound_only and conn.laddr.port not in listening:
                continue
            events.append(
                PacketEvent(
                    src_ip=conn.raddr.ip,
                    dst_ip=conn.laddr.ip,
                    src_port=int(conn.raddr.port),
                    dst_port=int(conn.laddr.port),
                    protocol="TCP",
                    timestamp=now,
                )
            )
        return events

    def _run(self) -> None:
        failures = 0
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                for event in self.poll():
                    self._on_event(event)
            except MonitorError:
                raise
            except Exception as exc:
                failures += 1
                self.error = f"{type(exc).__name__}: {exc}"
                if _is_access_denied(exc):
                    raise MonitorError(
                        "Connection monitoring needs elevated privileges on this system"
                    ) from exc
                if failures == 1:
                    logger.warning("Connection monitoring failed: %s", exc)
                if failures >= MAX_FAILURES:
                    raise MonitorError(
                        f"Connection monitoring keeps failing, giving up: {exc}"
                    ) from exc
                self._stop.wait(2.0)
                continue
            failures = 0
            self.error = None
            self.polls += 1
            remaining = self.config.monitoring_interval - (time.monotonic() - started)
            self._stop.wait(max(remaining, 0.0))


def _is_access_denied(exc: BaseException) -> bool:
    return type(exc).__name__ == "AccessDenied" or isinstance(exc, PermissionError)


def system_local_addresses() -> list[str]:
    """Return this machine's unicast addresses (best effort)."""
    import socket

    addresses: list[str] = []
    try:
        import psutil

        for _name, entries in psutil.net_if_addrs().items():
            for entry in entries:
                if entry.family in (socket.AF_INET, socket.AF_INET6) and entry.address:
                    addresses.append(entry.address.split("%", 1)[0])
    except Exception:
        logger.debug("Could not enumerate local addresses", exc_info=True)
    return addresses


def infer_local_addresses(path: str | Path, limit: int = 20000) -> list[str]:
    """Return the address most packets in a capture are addressed to.

    Used so replayed captures are counted as inbound traffic.
    """
    from collections import Counter

    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader

    counts: Counter[str] = Counter()
    with PcapReader(str(path)) as reader:
        for index, packet in enumerate(reader):
            if index >= limit:
                break
            if IP in packet:
                counts[str(packet[IP].dst)] += 1
            elif IPv6 in packet:
                counts[str(packet[IPv6].dst)] += 1
    if not counts:
        return []
    return [counts.most_common(1)[0][0]]


def _system_connections() -> Iterable[object]:
    import psutil

    return psutil.net_connections(kind="inet")


def _listening_ports(connections: Iterable[object]) -> set[int]:
    import psutil

    return {
        conn.laddr.port for conn in connections if conn.status == psutil.CONN_LISTEN and conn.laddr
    }


class PcapReplayMonitor(Monitor):
    """Replays a capture file through the same path as live capture."""

    mode = "pcap"
    # Longest pause between two packets; idle time in captures is compressed.
    MAX_GAP_SECONDS = 1.0

    def __init__(
        self,
        config: Config,
        on_event: EventCallback,
        path: str | Path,
        *,
        speed: float | None = None,
        loop: bool | None = None,
    ) -> None:
        super().__init__(on_event)
        self.config = config
        self.path = Path(path)
        self.speed = config.pcap_speed if speed is None else speed
        self.loop = config.pcap_loop if loop is None else loop
        self.packets_replayed = 0
        self.loops_completed = 0

    def start(self) -> None:
        if not self.path.is_file():
            raise MonitorError(f"Capture file not found: {self.path}")
        try:
            import scapy  # noqa: F401
        except ImportError as exc:
            raise MonitorError(f"scapy is not installed: {exc}") from exc
        super().start()

    def _run(self) -> None:
        from scapy.utils import PcapReader

        while not self._stop.is_set():
            previous: float | None = None
            # Deadline pacing instead of Event.wait() per packet: a flood
            # packet every ~0.4ms makes a wait() call per packet, and on
            # Windows each tiny wait overshoots to the scheduler quantum
            # (~5-15ms), throttling a 1600 pkt/s flood to ~190 pkt/s -- slow
            # enough that demo rates never reach the detection threshold.
            # Scheduling against a monotonic deadline batches the waits and
            # the processing time counts toward the schedule.
            started_at = time.monotonic()
            scheduled_elapsed = 0.0  # sum of (capped) capture gaps, seconds
            with PcapReader(str(self.path)) as reader:
                for packet in reader:
                    if self._stop.is_set():
                        return
                    event = packet_to_event(packet)
                    if event is None:
                        continue
                    if self.speed > 0 and previous is not None:
                        scheduled_elapsed += min(
                            max(event.timestamp - previous, 0.0),
                            self.MAX_GAP_SECONDS * self.speed,
                        )
                        delay = started_at + scheduled_elapsed / self.speed - time.monotonic()
                        if delay > 0.001 and self._stop.wait(delay):
                            return
                    previous = event.timestamp
                    self.packets_replayed += 1
                    self._on_event(event)
            self.loops_completed += 1
            if not self.loop:
                return
            logger.info("Replaying %s again (loop %d)", self.path.name, self.loops_completed)


class DemoMonitor(PcapReplayMonitor):
    """Replays a generated capture in a loop so the dashboard can be explored."""

    mode = "demo"

    def __init__(self, config: Config, on_event: EventCallback) -> None:
        # Per-process filename: a single shared temp path raced between
        # concurrent instances and reused stale/corrupt captures forever.
        path = Path(tempfile.gettempdir()) / f"ddos-detection-demo-{os.getpid()}.pcap"
        super().__init__(config, on_event, path, speed=1.0, loop=True)

    def start(self) -> None:
        if not self.path.is_file() or self.path.stat().st_size == 0:
            from ddos_detection.core.sample_traffic import write_sample_capture

            logger.info("Generating demo capture at %s", self.path)
            summary = write_sample_capture(self.path)
            logger.info(
                "Demo capture ready: %d packets over %d seconds",
                summary["packets"],
                summary["duration"],
            )
        super().start()


def create_monitor(mode: str, config: Config, on_event: EventCallback) -> Monitor:
    """Build the monitor for ``mode`` (see :data:`ddos_detection.config.MONITOR_MODES`).

    Raises:
        ValueError: For an unknown mode.
    """
    if mode == "capture":
        return PacketCaptureMonitor(config, on_event)
    if mode == "connections":
        return ConnectionMonitor(config, on_event)
    if mode == "pcap":
        return PcapReplayMonitor(config, on_event, config.pcap_file)
    if mode == "demo":
        return DemoMonitor(config, on_event)
    raise ValueError(f"Unknown monitor mode {mode!r}; expected one of {MONITOR_MODES}")
