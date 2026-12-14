"""Detection service: analysis loop pieces, alerts, blocklist."""

import time

from ddos_detection.core.traffic import PacketEvent


def feed(service, ip, rate, now, dst_port=80, flags="S"):
    for _ in range(rate):
        service.tracker.record(
            PacketEvent(src_ip=ip, dst_ip="192.168.1.50", dst_port=dst_port, size=60, flags=flags),
            now=now,
        )


def make_service(**overrides):
    from ddos_detection.config import Config
    from ddos_detection.core.service import DetectionService

    clock = overrides.pop("clock", time.time)
    config = Config(
        time_window=1,
        history_window=60,
        rate_threshold=10.0,
        global_rate_threshold=50.0,
        global_source_threshold=5,
        alert_cooldown=60,
        log_to_file=False,
    )
    for name, value in overrides.items():
        setattr(config, name, value)
    service = DetectionService(config, clock=clock)
    service.tracker.add_local_network("192.168.1.50")
    return service


def test_analyze_flags_attacker(service):
    feed(service, "203.0.113.7", 30, now=1000.0)
    detections = service.analyze(now=1000.5)
    assert any(d.scope == "source" and d.ip == "203.0.113.7" for d in detections)
    assert len(service.alerts) == 1
    assert service.alerts[0]["ip"] == "203.0.113.7"


def test_alert_cooldown_suppresses_repeats(service):
    for second in range(3):
        feed(service, "203.0.113.7", 30, now=1000.0 + second)
        service.analyze(now=1000.5 + second)
    assert len(service.alerts) == 1  # cooldown is 60s


def test_cooldown_expires(service):
    feed(service, "203.0.113.7", 30, now=1000.0)
    service.analyze(now=1000.5)
    feed(service, "203.0.113.7", 30, now=1100.0)
    service.analyze(now=1100.5)
    assert len(service.alerts) == 2


def test_no_cooldown_spam_when_quiet(service):
    feed(service, "203.0.113.7", 2, now=1000.0)
    assert service.analyze(now=1000.5) == []
    assert list(service.alerts) == []


def test_auto_block_and_expiry():
    now = [1000.0]
    service = make_service(auto_block=True, block_duration=30, clock=lambda: now[0])
    feed(service, "203.0.113.7", 30, now=1000.0)
    service.analyze(now=1000.5)
    assert service.is_blocked("203.0.113.7")
    entries = service.blocklist()
    assert entries[0]["automatic"] is True
    assert entries[0]["until"] == 1030.5

    # Blocked sources are not reported again
    feed(service, "203.0.113.7", 30, now=1001.0)
    detections = service.analyze(now=1001.5)
    assert not any(d.ip == "203.0.113.7" for d in detections)

    # Once the block duration passes, the entry is dropped
    now[0] = 1050.0
    service._expire_blocks(now=1050.0)
    assert not service.is_blocked("203.0.113.7")


def test_manual_block_without_expiry(service):
    entry = service.block("203.0.113.7", reason="test")
    assert entry is not None and entry.until is None
    assert service.is_blocked("203.0.113.7")
    removed = service.unblock("203.0.113.7")
    assert removed is not None
    assert not service.is_blocked("203.0.113.7")
    assert service.unblock("203.0.113.7") is None


def test_block_invalid_ip_returns_none(service):
    assert service.block("not-an-ip") is None


def test_block_rejects_local_address():
    service = make_service()
    entry = service.block("127.0.0.1")
    assert entry is None or entry.ip != "127.0.0.1"


def test_reset_keeps_blocklist(service):
    service.block("203.0.113.7")
    feed(service, "203.0.113.7", 30, now=1000.0)
    service.analyze(now=1000.5)
    service.reset()
    assert service.tracker.total_events == 0
    assert list(service.alerts) == []
    assert service.is_blocked("203.0.113.7")


def test_overview_shape(service):
    feed(service, "203.0.113.7", 5, now=1000.0)
    overview = service.overview(now=1000.5)
    assert overview["mode"] == "idle"
    assert overview["active_sources"] == 1
    assert overview["global"]["unsolicited_events"] == 5
    assert "detector" in overview


def test_dashboard_state_includes_history(service):
    feed(service, "203.0.113.7", 5, now=1000.0)
    state = service.dashboard_state()
    assert "overview" in state and "history" in state


def test_detector_statistics_passthrough():
    service = make_service()
    stats = service.detector_statistics()
    assert stats["ml_enabled"] is True  # config default


def test_record_event_uses_ingest_time_not_packet_time():
    """Replayed packets carry historical timestamps but must be counted now.

    Uses the service's (fake) clock for ingest, so the snapshot at 1000.5
    sees the event because it was recorded *at* 1000.x -- not because the
    tracker counts buckets from the future.
    """
    service = make_service(clock=lambda: 1000.0)
    event = PacketEvent(
        src_ip="203.0.113.7", dst_ip="192.168.1.50", dst_port=80, size=60, timestamp=100.0
    )
    service._on_event(event)
    sources, _ = service.snapshot(now=1000.5)
    assert sources and sources[0].events == 1
    # And a snapshot from *before* ingest must not see it.
    earlier, _ = service.snapshot(now=999.5)
    assert earlier == []


def test_event_listener_receives_detections(service):
    seen = []
    service.add_event_listener(lambda event, payload: seen.append((event, payload)))
    feed(service, "203.0.113.7", 30, now=1000.0)
    service.analyze(now=1000.5)
    detections = [payload for name, payload in seen if name == "detection"]
    assert len(detections) == 1
    assert detections[0]["ip"] == "203.0.113.7"
    assert service.alerts_total == 1


def test_analyze_returns_only_alerted_detections(service):
    """Cooldown-suppressed detections are not 'raised as alerts'."""
    feed(service, "203.0.113.7", 30, now=1000.0)
    first = service.analyze(now=1000.5)
    feed(service, "203.0.113.7", 30, now=1001.0)
    second = service.analyze(now=1001.5)  # inside the 60s cooldown
    assert len(first) == 1
    assert second == []
    assert len(service.alerts) == 1


def test_block_negative_duration_rejected(service):
    import pytest

    from ddos_detection.utils.validators import ValidationError

    with pytest.raises(ValidationError):
        service.block("203.0.113.7", duration=-5)


def test_overview_and_sources_single_snapshot(service):
    feed(service, "203.0.113.7", 5, now=1000.0)
    overview, sources = service.overview_and_sources(now=1000.5)
    assert overview["active_sources"] == len(sources) == 1
    assert overview["alerts_total"] == 0
    service.reset()
    # alerts_total is monotonic (Prometheus) even though the log is cleared
    assert service.overview(now=1000.5)["alerts_total"] == 0
