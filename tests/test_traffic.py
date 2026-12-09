"""Traffic tracker: classification, windows, eviction."""

from ddos_detection.core.traffic import PacketEvent, TrafficTracker

LOCAL = "192.168.1.50"


def event(src, dst=LOCAL, src_port=12345, dst_port=80, size=100, flags="S", protocol="TCP"):
    return PacketEvent(
        src_ip=src,
        dst_ip=dst,
        src_port=src_port,
        dst_port=dst_port,
        size=size,
        protocol=protocol,
        flags=flags,
    )


def make_tracker(**overrides):
    from ddos_detection.config import Config

    config = Config(time_window=5, history_window=60, log_to_file=False)
    for name, value in overrides.items():
        setattr(config, name, value)
    tracker = TrafficTracker(config)
    tracker.add_local_network(LOCAL)
    return tracker


def test_inbound_events_are_counted():
    tracker = make_tracker()
    for second in range(3):
        tracker.record(event("1.2.3.4"), now=1000 + second)
        tracker.record(event("1.2.3.4"), now=1000 + second)
    sources, global_ = tracker.snapshot(now=1002.5)
    assert len(sources) == 1
    assert sources[0].events == 6
    assert sources[0].unsolicited_events == 6
    assert sources[0].rate == 6 / 5
    assert global_.events == 6
    assert global_.unsolicited_events == 6


def test_outbound_traffic_marks_peers():
    tracker = make_tracker()
    tracker.record(event(LOCAL, dst="9.9.9.9", flags="S"), now=1000)
    accepted = tracker.record(event("9.9.9.9", dst_port=443, flags="SA"), now=1001)
    assert accepted is True
    sources, _ = tracker.snapshot(now=1001.5)
    source = next(s for s in sources if s.ip == "9.9.9.9")
    assert source.peer is True
    assert source.events == 1
    assert source.unsolicited_events == 0  # replies from peers are not unsolicited


def test_uncontacted_source_is_unsolicited():
    tracker = make_tracker()
    tracker.record(event("8.8.8.7"), now=1000)
    sources, _ = tracker.snapshot(now=1000.5)
    assert sources[0].peer is False
    assert sources[0].unsolicited_events == 1


def test_inbound_only_ignores_transit_traffic():
    tracker = make_tracker()
    assert tracker.record(event("1.2.3.4", dst="5.6.7.8"), now=1000) is False
    assert tracker.total_events == 0
    assert tracker.ignored_events == 1


def test_direction_all_counts_transit():
    tracker = make_tracker(traffic_direction="all")
    assert tracker.record(event("1.2.3.4", dst="5.6.7.8"), now=1000) is True


def test_ignore_private_sources():
    tracker = make_tracker(ignore_private_sources=True)
    assert tracker.record(event("192.168.1.99"), now=1000) is False
    assert tracker.record(event("8.8.8.8"), now=1000) is True


def test_unusable_sources_rejected():
    tracker = make_tracker()
    for src in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "not-an-ip"):
        assert tracker.record(event(src), now=1000) is False
    assert tracker.total_events == 0


def test_peer_classification_expires():
    tracker = make_tracker()
    tracker.record(event(LOCAL, dst="9.9.9.9", flags="S"), now=1000)
    # Within the peer TTL (300s) the reply is a peer, afterwards it is not.
    assert tracker.record(event("9.9.9.9", flags="SA"), now=1001) is True
    sources, _ = tracker.snapshot(now=1001.5)
    assert sources[0].peer is True
    tracker.record(event("9.9.9.9", flags="S"), now=1000 + 301)
    sources, _ = tracker.snapshot(now=1000 + 301.5)
    assert sources[0].peer is False


def test_port_tracking_and_syn_ratio():
    tracker = make_tracker()
    for port in (80, 443, 22):
        tracker.record(event("1.2.3.4", dst_port=port), now=1000)
    tracker.record(event("1.2.3.4", dst_port=80, flags="PA"), now=1000)
    sources, _ = tracker.snapshot(now=1000.5)
    source = sources[0]
    assert source.unique_ports == 3
    assert source.syn_ratio == 0.75


def test_prune_removes_stale_sources():
    tracker = make_tracker()
    tracker.record(event("1.2.3.4"), now=1000)
    tracker.record(event("5.6.7.8"), now=1100)
    assert tracker.prune(now=1005) == 0  # inside the history window
    assert tracker.prune(now=1061) == 1  # 1.2.3.4 has been silent for 61s
    assert tracker.source_count == 1
    assert tracker.prune(now=1200) == 1
    assert tracker.source_count == 0


def test_eviction_under_limit():
    tracker = make_tracker(max_sources=10)
    for index in range(12):
        tracker.record(event(f"10.0.0.{index}"), now=1000)
    assert tracker.source_count == 10
    assert tracker.evicted_sources == 2
    sources, _ = tracker.snapshot(now=1000.5)
    assert all(source.ip != "10.0.0.0" for source in sources)


def test_history_buckets():
    tracker = make_tracker()
    tracker.record(event("1.2.3.4"), now=1000)
    tracker.record(event("1.2.3.4"), now=1001)
    history = tracker.history(seconds=60)
    assert len(history) == 2
    assert history[0]["events"] == 1
    assert history[1]["events"] == 1


def test_reset_clears_counters():
    tracker = make_tracker()
    tracker.record(event("1.2.3.4"), now=1000)
    tracker.reset()
    assert tracker.source_count == 0
    assert tracker.total_events == 0
    assert tracker.local_networks  # local config survives


def test_is_local_with_networks():
    tracker = make_tracker(local_addresses=("10.0.0.0/24",))
    assert tracker.is_local("10.0.0.5") is True
    assert tracker.is_local("10.0.1.5") is False
