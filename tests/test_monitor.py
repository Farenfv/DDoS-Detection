"""Monitors: connection polling, pcap replay, packet conversion."""

import time
from types import SimpleNamespace

import psutil
import pytest

from ddos_detection.config import Config
from ddos_detection.core.monitor import (
    ConnectionMonitor,
    MonitorError,
    PcapReplayMonitor,
    create_monitor,
    infer_local_addresses,
    packet_to_event,
    system_local_addresses,
)
from ddos_detection.core.sample_traffic import (
    DURATION,
    LOCAL_ADDRESS,
    SYN_FLOODERS,
    UDP_FLOODERS,
    write_sample_capture,
)


def make_config(**overrides):
    config = Config(traffic_direction="inbound", log_to_file=False)
    for name, value in overrides.items():
        setattr(config, name, value)
    return config


def conn(status, raddr=None, laddr=None):
    return SimpleNamespace(status=status, raddr=raddr, laddr=laddr)


def addr(ip, port):
    return SimpleNamespace(ip=ip, port=port)


def test_connection_monitor_inbound_filters_to_listening_ports():
    config = make_config(traffic_direction="inbound")
    connections = [
        conn(psutil.CONN_LISTEN, laddr=addr("0.0.0.0", 80)),
        conn(psutil.CONN_LISTEN, laddr=addr("0.0.0.0", 443)),
        conn(psutil.CONN_ESTABLISHED, raddr=addr("9.9.9.9", 5555), laddr=addr("192.168.1.50", 80)),
        conn(psutil.CONN_ESTABLISHED, raddr=addr("8.8.4.4", 53), laddr=addr("192.168.1.50", 443)),
        # established on a port nothing listens on -> outbound, ignored
        conn(
            psutil.CONN_ESTABLISHED, raddr=addr("6.6.6.6", 443), laddr=addr("192.168.1.50", 51234)
        ),
        conn(psutil.CONN_TIME_WAIT, raddr=addr("7.7.7.7", 80), laddr=addr("192.168.1.50", 80)),
    ]
    monitor = ConnectionMonitor(config, lambda _e: None, connection_source=lambda: connections)
    events = monitor.poll(now=1000.0)
    remote_ips = {event.src_ip for event in events}
    assert remote_ips == {"9.9.9.9", "8.8.4.4"}
    assert all(event.dst_port in (80, 443) for event in events)


def test_connection_monitor_direction_all():
    config = make_config(traffic_direction="all")
    connections = [
        conn(
            psutil.CONN_ESTABLISHED, raddr=addr("6.6.6.6", 443), laddr=addr("192.168.1.50", 51234)
        ),
    ]
    monitor = ConnectionMonitor(config, lambda _e: None, connection_source=lambda: connections)
    events = monitor.poll(now=1000.0)
    assert [event.src_ip for event in events] == ["6.6.6.6"]


def test_connection_monitor_loop_stops_cleanly():
    config = make_config(monitoring_interval=0.05)
    monitor = ConnectionMonitor(config, lambda _e: None, connection_source=lambda: [])
    monitor.start()
    assert monitor.alive
    monitor.stop(timeout=3.0)
    assert not monitor.alive
    assert monitor.polls >= 1


def test_packet_to_event_tcp():
    from scapy.all import IP, TCP, Ether

    packet = Ether() / IP(src="1.2.3.4", dst="5.6.7.8") / TCP(sport=1111, dport=80, flags="S")
    packet.time = 1234.5
    event = packet_to_event(packet)
    assert event is not None
    assert event.src_ip == "1.2.3.4"
    assert event.dst_ip == "5.6.7.8"
    assert event.src_port == 1111
    assert event.dst_port == 80
    assert event.protocol == "TCP"
    assert event.is_syn
    assert event.size > 0


def test_packet_to_event_udp_and_non_ip():
    from scapy.all import IP, UDP, Ether, Raw

    packet = IP(src="1.2.3.4", dst="5.6.7.8") / UDP(sport=53, dport=5000)
    event = packet_to_event(packet)
    assert event is not None and event.protocol == "UDP"
    assert packet_to_event(Ether() / Raw(b"not-ip")) is None


def wait_until(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_sample_capture_replay(tmp_path):
    path = tmp_path / "sample.pcap"
    summary = write_sample_capture(path)
    assert summary["packets"] > 500
    assert summary["duration"] == DURATION

    events = []
    config = make_config()
    monitor = PcapReplayMonitor(config, events.append, path, speed=0)  # no pacing
    monitor.start()
    # Generous timeout: replay dissects 22k scapy packets, and under
    # coverage instrumentation on shared CI runners that exceeds 15s.
    assert wait_until(lambda: len(events) >= summary["packets"], timeout=60.0), monitor.error
    monitor.stop(timeout=10.0)
    assert len(events) == summary["packets"]
    inbound = [event for event in events if event.dst_ip == LOCAL_ADDRESS]
    assert inbound, "capture should contain inbound traffic"
    flooders = {event.src_ip for event in events if event.src_ip in SYN_FLOODERS + UDP_FLOODERS}
    assert flooders == set(SYN_FLOODERS) | set(UDP_FLOODERS)
    syns = [event for event in events if event.is_syn and event.src_ip in SYN_FLOODERS]
    assert len(syns) > 1000, "SYN flood should dominate the capture"


def test_replay_pacing_keeps_up_with_flood(tmp_path):
    """Regression (Windows): per-packet Event.wait() pacing throttled the
    replay to ~1/8 speed, diluting demo flood rates below detection."""
    path = tmp_path / "paced.pcap"
    summary = write_sample_capture(path)
    assert summary["packets"] > 500
    events = []
    monitor = PcapReplayMonitor(make_config(), events.append, path, speed=1.0, loop=False)
    monitor.start()

    def flood_syns():
        return sum(1 for e in events if e.is_syn and e.src_ip in SYN_FLOODERS)

    # The flood starts at capture t=8s and reaches full rate at t=14s, so a
    # realtime-paced replay passes 1000 flood SYNs well within 20s wall time.
    assert wait_until(lambda: flood_syns() >= 1000, timeout=20.0), (
        f"only {flood_syns()} flood SYNs in 20s: {monitor.error}"
    )
    monitor.stop(timeout=10.0)


def test_replay_loop_repeats(tmp_path):
    path = tmp_path / "loop.pcap"
    write_sample_capture(path)
    events = []
    config = make_config()
    monitor = PcapReplayMonitor(config, events.append, path, speed=0, loop=True)
    monitor.start()
    assert wait_until(lambda: monitor.loops_completed >= 2, timeout=60.0), monitor.error
    monitor.stop(timeout=10.0)
    assert monitor.loops_completed >= 2
    assert len(events) >= 2 * summary_count(path)


def summary_count(path):
    from scapy.utils import PcapReader

    with PcapReader(str(path)) as reader:
        return sum(1 for _ in reader)


def test_replay_missing_file_raises(tmp_path):
    monitor = PcapReplayMonitor(make_config(), lambda _e: None, tmp_path / "nope.pcap")
    with pytest.raises(MonitorError):
        monitor.start()


def test_infer_local_addresses(tmp_path):
    path = tmp_path / "sample.pcap"
    write_sample_capture(path)
    assert infer_local_addresses(path) == [LOCAL_ADDRESS]


def test_create_monitor_modes():
    config = make_config()
    assert create_monitor("connections", config, lambda _e: None).mode == "connections"
    assert create_monitor("demo", config, lambda _e: None).mode == "demo"
    with pytest.raises(ValueError):
        create_monitor("telepathy", config, lambda _e: None)


def test_system_local_addresses_returns_some():
    # Environment-dependent (containers/CI may enumerate none): the contract
    # is a list of strings, possibly empty -- never an exception.
    addresses = system_local_addresses()
    assert isinstance(addresses, list)
    assert all(isinstance(address, str) for address in addresses)
