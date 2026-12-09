"""Generated capture used by demo mode and the tests.

The capture holds 30 seconds of traffic for one workstation: ordinary
browsing and DNS lookups (replies from hosts the workstation contacted),
then a SYN flood from three addresses and a UDP flood from two more.  It is
deterministic, so every replay looks the same.

All addresses come from the documentation ranges in RFC 5737.
"""

from __future__ import annotations

import struct
from pathlib import Path
from random import Random
from typing import Any

# Address of the recorded workstation; demo mode treats it as local.
LOCAL_ADDRESS = "192.168.1.50"

LOCAL_MAC = "02:00:00:00:00:01"
GATEWAY_MAC = "02:00:00:00:00:02"

DURATION = 30.0
# SYN flood: ramps up, then holds, then stops.
SYN_FLOOD_START = 8.0
SYN_FLOOD_FULL = 14.0
SYN_FLOOD_END = 26.0
SYN_RATE_START = 50.0
SYN_RATE_FULL = 400.0
SYN_FLOOD_PORTS = (80, 443)
# UDP flood from two more addresses.
UDP_FLOOD_START = 16.0
UDP_FLOOD_END = 24.0
UDP_FLOOD_RATE = 200.0
UDP_FLOOD_SIZE = 900

SYN_FLOODERS = ("203.0.113.7", "203.0.113.8", "198.51.100.7")
UDP_FLOODERS = ("203.0.113.99", "198.51.100.99")
PEERS = ("192.0.2.10", "192.0.2.20", "192.0.2.30")
RESOLVER = "192.0.2.53"

_ETH, _IPV4 = 14, 20


def _sum16(data: bytes) -> int:
    """Folded one's-complement sum of the 16-bit words in ``data``."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    return _sum16_fold(total)


def _sum16_fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _checksum(total: int) -> int:
    return ~_sum16_fold(total) & 0xFFFF


class _FloodFrame:
    """A frame template whose ports, IP ID and checksums are cheap to vary.

    Floods are 98% of the capture, so building a scapy packet per datagram
    would take ten seconds.  One's-complement checksums are additive: a
    changed 16-bit field only adds its new value to the precomputed sum.
    """

    def __init__(self, src: str, dst: str, protocol: str, payload_size: int = 0) -> None:
        from scapy.all import IP, TCP, UDP, Ether, Raw

        from_mac, to_mac = (
            (LOCAL_MAC, GATEWAY_MAC) if src == LOCAL_ADDRESS else (GATEWAY_MAC, LOCAL_MAC)
        )
        if protocol == "TCP":
            transport: Any = TCP(sport=0, dport=0, flags="S", chksum=0)
        else:
            transport = UDP(sport=0, dport=0, chksum=0) / Raw(bytes(payload_size))
        self.frame = bytearray(
            bytes(Ether(src=from_mac, dst=to_mac) / IP(src=src, dst=dst) / transport)
        )
        self.l4 = _ETH + (self.frame[_ETH] & 0x0F) * 4
        # Pseudo-header: addresses, zero byte, protocol, transport length.
        pseudo = struct.pack(
            "!4s4sBBH",
            self.frame[_ETH + 12 : _ETH + 16],
            self.frame[_ETH + 16 : _ETH + 20],
            0,
            self.frame[_ETH + 9],
            len(self.frame) - self.l4,
        )
        self.l4_base = _sum16(pseudo + bytes(self.frame[self.l4 :]))
        self.checksum_at = self.l4 + (16 if protocol == "TCP" else 6)
        header = bytearray(self.frame[_ETH : self.l4])
        header[4:6] = header[10:12] = b"\0\0"  # IP ID and checksum
        self.ip_base = _sum16(bytes(header))

    def build(self, sport: int, dport: int, ip_id: int) -> bytes:
        frame = bytearray(self.frame)
        struct.pack_into("!H", frame, _ETH + 4, ip_id)
        struct.pack_into("!H", frame, _ETH + 10, _checksum(self.ip_base + ip_id))
        struct.pack_into("!H", frame, self.l4, sport)
        struct.pack_into("!H", frame, self.l4 + 2, dport)
        struct.pack_into("!H", frame, self.checksum_at, _checksum(self.l4_base + sport + dport))
        return bytes(frame)


def _frame(src: str, dst: str) -> Any:
    from scapy.all import Ether

    if src == LOCAL_ADDRESS:
        return Ether(src=LOCAL_MAC, dst=GATEWAY_MAC)
    return Ether(src=GATEWAY_MAC, dst=LOCAL_MAC)


def build_sample_records(seed: int = 7) -> list[tuple[float, bytes]]:
    """Build the demo capture as ``(timestamp, frame bytes)`` pairs, unsorted."""
    from scapy.all import IP, TCP, UDP, Raw

    rng = Random(seed)
    records: list[tuple[float, bytes]] = []

    def tcp(
        t: float, src: str, dst: str, sport: int, dport: int, flags: str, payload: bytes = b""
    ) -> None:
        packet = (
            _frame(src, dst) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
        )
        if payload:
            packet /= Raw(payload)
        records.append((t, bytes(packet)))

    def udp(t: float, src: str, dst: str, sport: int, dport: int, size: int) -> None:
        packet = _frame(src, dst) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
        packet /= Raw(bytes(size))
        records.append((t, bytes(packet)))

    # --- Normal traffic: short HTTPS sessions with sites we contacted -----
    for index, peer in enumerate(PEERS):
        t = 0.2 + index * 0.3
        while t < DURATION:
            port = rng.randint(49152, 65535)
            tcp(t, LOCAL_ADDRESS, peer, port, 443, "S")
            tcp(t + 0.05, peer, LOCAL_ADDRESS, 443, port, "SA")
            tcp(t + 0.06, LOCAL_ADDRESS, peer, port, 443, "A")
            tcp(t + 0.12, peer, LOCAL_ADDRESS, 443, port, "A", bytes(1346))
            tcp(t + 0.30, peer, LOCAL_ADDRESS, 443, port, "FA", bytes(1146))
            t += rng.uniform(0.9, 1.6)

    for t in (1.0, 4.5, 8.0, 17.5, 22.0, 27.0):
        port = rng.randint(49152, 65535)
        udp(t, LOCAL_ADDRESS, RESOLVER, port, 53, 40)
        udp(t + 0.04, RESOLVER, LOCAL_ADDRESS, 53, port, 120)

    # --- SYN flood: ramp up, hold, stop ------------------------------------
    syn_frames = {
        (flooder, dport): _FloodFrame(flooder, LOCAL_ADDRESS, "TCP")
        for flooder in SYN_FLOODERS
        for dport in SYN_FLOOD_PORTS
    }
    for flooder in SYN_FLOODERS:
        t = SYN_FLOOD_START
        while t < SYN_FLOOD_END:
            rate = SYN_RATE_FULL
            if t < SYN_FLOOD_FULL:
                progress = (t - SYN_FLOOD_START) / (SYN_FLOOD_FULL - SYN_FLOOD_START)
                rate = SYN_RATE_START + (SYN_RATE_FULL - SYN_RATE_START) * progress
            dport = rng.choice(SYN_FLOOD_PORTS)
            frame = syn_frames[(flooder, dport)].build(
                rng.randint(1024, 65535), dport, rng.randint(0, 65535)
            )
            records.append((t, frame))
            t += 1.0 / rate

    # --- UDP flood -----------------------------------------------------------
    udp_frames = {
        flooder: _FloodFrame(flooder, LOCAL_ADDRESS, "UDP", UDP_FLOOD_SIZE)
        for flooder in UDP_FLOODERS
    }
    for flooder in UDP_FLOODERS:
        t = UDP_FLOOD_START
        while t < UDP_FLOOD_END:
            sport, dport = rng.randint(1024, 65535), rng.randint(1024, 65535)
            records.append((t, udp_frames[flooder].build(sport, dport, rng.randint(0, 65535))))
            t += 1.0 / UDP_FLOOD_RATE

    return records


def write_sample_capture(path: Path, seed: int = 7) -> dict[str, Any]:
    """Write the demo capture to ``path`` and return a summary."""
    records = sorted(build_sample_records(seed), key=lambda record: record[0])
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, frame in records:
            seconds = int(timestamp)
            micros = round((timestamp - seconds) * 1_000_000)
            if micros >= 1_000_000:
                seconds, micros = seconds + 1, micros - 1_000_000
            handle.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
            handle.write(frame)
    return {
        "packets": len(records),
        "duration": DURATION,
        "size_bytes": path.stat().st_size,
        "local_address": LOCAL_ADDRESS,
        "syn_flooders": list(SYN_FLOODERS),
        "udp_flooders": list(UDP_FLOODERS),
    }
