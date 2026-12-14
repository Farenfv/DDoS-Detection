"""Sliding-window traffic counters.

Events (one captured packet, or one established connection when packet
capture is unavailable) are counted per source address in one-second
buckets.  A fixed-size ring of buckets per source, plus one global ring,
keeps memory bounded regardless of the event rate, and every query costs
O(window) rather than O(packets).

Remote hosts are classified as *peers* when this host recently sent
traffic to them.  Replies from peers (downloads, DNS answers, ...) are
counted but kept apart from *unsolicited* traffic, which is what the
detector looks at.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

from ddos_detection.config import Config
from ddos_detection.utils.logger import get_logger

logger = get_logger(__name__)

# Unique destination ports tracked per second; larger scans are capped.
MAX_PORTS_PER_BUCKET = 64
# Seconds an outbound contact keeps a remote host classified as a peer.
PEER_TTL_SECONDS = 300

OTHER = "OTHER"


@dataclass(slots=True)
class PacketEvent:
    """One observed event: a captured packet or an established connection."""

    src_ip: str
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    size: int = 0
    protocol: str = OTHER
    # TCP flags as reported by scapy ("S", "PA", ...).
    flags: str = ""
    timestamp: float = 0.0

    @property
    def is_syn(self) -> bool:
        return "S" in self.flags and "A" not in self.flags


@dataclass(slots=True)
class _Bucket:
    second: int
    events: int = 0
    unsolicited: int = 0
    bytes: int = 0
    syn: int = 0
    ports: set[int] | None = None


@dataclass(slots=True)
class _Source:
    address: str
    first_seen: float
    last_seen: float
    buckets: deque[_Bucket]
    peer: bool = False
    total_events: int = 0
    total_bytes: int = 0


@dataclass(frozen=True, slots=True)
class SourceFeatures:
    """Per-source statistics for one analysis window."""

    ip: str
    events: int
    rate: float
    unsolicited_events: int
    unsolicited_rate: float
    bytes: int
    avg_size: float
    unique_ports: int
    peak_rate: int
    syn_ratio: float
    peer: bool
    first_seen: float
    last_seen: float
    total_events: int
    total_bytes: int


@dataclass(frozen=True, slots=True)
class GlobalFeatures:
    """Aggregate statistics for one analysis window."""

    events: int
    rate: float
    unsolicited_events: int
    unsolicited_rate: float
    unsolicited_sources: int
    bytes: int
    syn_ratio: float
    window: int


@lru_cache(maxsize=8192)
def _parse_ip(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(address)
    except ValueError:
        return None


def _unusable(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
    )


def _bump(
    buckets: deque[_Bucket],
    second: int,
    event: PacketEvent,
    *,
    unsolicited: bool,
    track_ports: bool,
) -> None:
    bucket = buckets[-1] if buckets else None
    if bucket is None or bucket.second != second:
        bucket = None
        if buckets and second < buckets[-1].second:
            # Out-of-order event (clock step, replay jitter): reuse the
            # bucket for that second instead of appending a second,
            # out-of-order bucket that summarising would misread.
            for candidate in reversed(buckets):
                if candidate.second == second:
                    bucket = candidate
                    break
        if bucket is None:
            bucket = _Bucket(second)
            buckets.append(bucket)
    bucket.events += 1
    bucket.bytes += event.size
    if unsolicited:
        bucket.unsolicited += 1
        if event.is_syn:
            bucket.syn += 1
        if track_ports and event.dst_port:
            if bucket.ports is None:
                bucket.ports = set()
            if len(bucket.ports) < MAX_PORTS_PER_BUCKET:
                bucket.ports.add(event.dst_port)


def _summarize(
    buckets: deque[_Bucket], cutoff: int, upper: int | None = None
) -> tuple[int, int, int, int, int]:
    """Return (events, unsolicited, bytes, syn, peak unsolicited/s) in ``[cutoff, upper]``.

    Buckets after ``upper`` ("future" buckets relative to a caller-supplied
    ``now``) are excluded rather than silently counted, and out-of-range
    buckets are skipped instead of terminating the scan, so bucket order
    does not affect the result.
    """
    events = unsolicited = size = syn = peak = 0
    for bucket in buckets:
        if bucket.second < cutoff or (upper is not None and bucket.second > upper):
            continue
        events += bucket.events
        unsolicited += bucket.unsolicited
        size += bucket.bytes
        syn += bucket.syn
        peak = max(peak, bucket.unsolicited)
    return events, unsolicited, size, syn, peak


def _ports(buckets: deque[_Bucket], cutoff: int, upper: int | None = None) -> set[int]:
    ports: set[int] = set()
    for bucket in buckets:
        if bucket.second < cutoff or (upper is not None and bucket.second > upper):
            continue
        if bucket.ports:
            ports |= bucket.ports
    return ports


class TrafficTracker:
    """Thread-safe per-source and global counters."""

    def __init__(self, config: Config, local_addresses: Iterable[str] = ()) -> None:
        self.config = config
        # RLock: record() re-enters via is_local()/add helpers under the lock.
        self._lock = threading.RLock()
        # Ordered by most recent event so the quietest source is evicted first.
        self._sources: OrderedDict[str, _Source] = OrderedDict()
        self._global: deque[_Bucket] = deque(maxlen=config.history_window)
        self._peers: OrderedDict[str, float] = OrderedDict()
        self._local: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._inbound_only = config.traffic_direction == "inbound"
        self.total_events = 0
        self.total_bytes = 0
        self.outbound_events = 0
        self.ignored_events = 0
        self.evicted_sources = 0
        self.events_by_protocol: Counter[str] = Counter()
        for entry in (*config.local_addresses, *local_addresses):
            self.add_local_network(entry)

    # -- configuration ------------------------------------------------------

    def add_local_network(self, entry: str) -> None:
        """Treat an address or network as belonging to this host."""
        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            logger.warning("Ignoring invalid local address %r", entry)
            return
        with self._lock:
            if network not in self._local:
                self._local.append(network)

    @property
    def local_networks(self) -> tuple[str, ...]:
        """The addresses and networks considered to be this host."""
        with self._lock:
            return tuple(str(network) for network in self._local)

    def is_local(self, address: str) -> bool:
        ip = _parse_ip(address)
        if ip is None:
            return False
        with self._lock:
            return any(ip in network for network in self._local)

    # -- ingest -------------------------------------------------------------

    def record(self, event: PacketEvent, now: float | None = None) -> bool:
        """Record one event.  Returns True if it was accepted for analysis."""
        source = event.src_ip.split("%", 1)[0]
        destination = event.dst_ip.split("%", 1)[0]
        source_ip = _parse_ip(source)
        if source_ip is None or _unusable(source_ip):
            with self._lock:
                self.ignored_events += 1
            return False

        if self.is_local(source):
            # Traffic leaving this host: remember the peer, do not count it.
            with self._lock:
                if destination and not self.is_local(destination):
                    self._touch_peer(destination, now if now is not None else time.time())
                self.outbound_events += 1
            return False

        if self._inbound_only and not self.is_local(destination):
            with self._lock:
                self.ignored_events += 1
            return False
        if self.config.ignore_private_sources and not source_ip.is_global:
            with self._lock:
                self.ignored_events += 1
            return False

        now = time.time() if now is None else now
        second = int(now)
        with self._lock:
            peer = self._peers.get(source, 0.0) > now - PEER_TTL_SECONDS
            self.events_by_protocol[event.protocol] += 1
            _bump(self._global, second, event, unsolicited=not peer, track_ports=False)
            self.total_events += 1
            self.total_bytes += event.size

            state = self._sources.get(source)
            if state is None:
                if len(self._sources) >= self.config.max_sources:
                    self._sources.popitem(last=False)
                    self.evicted_sources += 1
                state = _Source(source, now, now, deque(maxlen=self.config.history_window))
                self._sources[source] = state
            else:
                self._sources.move_to_end(source)
            state.peer = peer
            state.last_seen = now
            state.total_events += 1
            state.total_bytes += event.size
            _bump(state.buckets, second, event, unsolicited=not peer, track_ports=True)
        return True

    def _touch_peer(self, address: str, now: float) -> None:
        self._peers[address] = now
        self._peers.move_to_end(address)
        while len(self._peers) > self.config.max_sources:
            self._peers.popitem(last=False)

    # -- maintenance --------------------------------------------------------

    def prune(self, now: float | None = None) -> int:
        """Forget sources and peers that have been silent.  Returns sources removed."""
        now = time.time() if now is None else now
        cutoff = now - self.config.history_window
        with self._lock:
            removed = 0
            while self._sources:
                address = next(iter(self._sources))
                if self._sources[address].last_seen >= cutoff:
                    break
                del self._sources[address]
                removed += 1
            while self._peers:
                address = next(iter(self._peers))
                if self._peers[address] >= now - PEER_TTL_SECONDS:
                    break
                del self._peers[address]
        return removed

    def reset(self) -> None:
        """Clear all counters.  Local addresses and peers are kept."""
        with self._lock:
            self._sources.clear()
            self._global.clear()
            self.total_events = 0
            self.total_bytes = 0
            self.outbound_events = 0
            self.ignored_events = 0
            self.evicted_sources = 0
            self.events_by_protocol.clear()

    # -- queries ------------------------------------------------------------

    @property
    def source_count(self) -> int:
        with self._lock:
            return len(self._sources)

    def counters(self) -> tuple[int, int, int, int, dict[str, int]]:
        """Consistent copy of the lifetime counters, taken under the lock.

        Copying ``events_by_protocol`` without the lock (as overview() used
        to) can raise ``RuntimeError: dictionary changed size during
        iteration`` when a packet with a new protocol lands mid-copy.
        """
        with self._lock:
            return (
                self.total_events,
                self.total_bytes,
                self.outbound_events,
                self.ignored_events,
                dict(self.events_by_protocol),
            )

    def snapshot(self, now: float | None = None) -> tuple[list[SourceFeatures], GlobalFeatures]:
        """Return per-source features for the current window, busiest first."""
        now = time.time() if now is None else now
        window = self.config.time_window
        cutoff = int(now) - window + 1
        upper = int(now)
        with self._lock:
            sources = [
                self._features(state, cutoff, window, upper) for state in self._sources.values()
            ]
            events, unsolicited, size, syn, _ = _summarize(self._global, cutoff, upper)
        sources = [source for source in sources if source.events > 0]
        sources.sort(key=lambda source: source.unsolicited_rate, reverse=True)
        global_ = GlobalFeatures(
            events=events,
            rate=events / window,
            unsolicited_events=unsolicited,
            unsolicited_rate=unsolicited / window,
            unsolicited_sources=sum(1 for source in sources if source.unsolicited_events > 0),
            bytes=size,
            syn_ratio=syn / unsolicited if unsolicited else 0.0,
            window=window,
        )
        return sources, global_

    @staticmethod
    def _features(
        state: _Source, cutoff: int, window: int, upper: int | None = None
    ) -> SourceFeatures:
        events, unsolicited, size, syn, peak = _summarize(state.buckets, cutoff, upper)
        return SourceFeatures(
            ip=state.address,
            events=events,
            rate=events / window,
            unsolicited_events=unsolicited,
            unsolicited_rate=unsolicited / window,
            bytes=size,
            avg_size=size / events if events else 0.0,
            unique_ports=len(_ports(state.buckets, cutoff, upper)),
            peak_rate=peak,
            syn_ratio=syn / unsolicited if unsolicited else 0.0,
            peer=state.peer,
            first_seen=state.first_seen,
            last_seen=state.last_seen,
            total_events=state.total_events,
            total_bytes=state.total_bytes,
        )

    def history(self, seconds: int | None = None) -> list[dict[str, int]]:
        """Return per-second event counts, oldest first."""
        seconds = seconds or self.config.history_window
        with self._lock:
            if not self._global:
                return []
            cutoff = self._global[-1].second - seconds + 1
            return [
                {
                    "time": bucket.second * 1000,
                    "events": bucket.events,
                    "unsolicited": bucket.unsolicited,
                }
                for bucket in self._global
                if bucket.second >= cutoff
            ]
