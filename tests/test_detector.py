"""Detector behaviour: thresholds, baselines, ML."""

from ddos_detection.config import Config
from ddos_detection.core.detector import AnomalyModel, DDoSDetector, feature_vector, threat_level
from ddos_detection.core.traffic import PacketEvent, SourceFeatures, TrafficTracker


def make_detector(**overrides):
    config = Config(
        time_window=1,
        history_window=60,
        rate_threshold=10.0,
        global_rate_threshold=50.0,
        global_source_threshold=5,
        log_to_file=False,
    )
    for name, value in overrides.items():
        setattr(config, name, value)
    return DDoSDetector(config)


def run_tick(detector, tracker, now, source_rates):
    """Record one second of traffic and run the detector on it."""
    for ip, rate in source_rates.items():
        for _ in range(int(rate)):
            tracker.record(
                PacketEvent(src_ip=ip, dst_ip="192.168.1.50", dst_port=80, size=60), now=now
            )
    sources, global_ = tracker.snapshot(now)
    return detector.evaluate(sources, global_, now)


def make_tracker(**overrides):
    tracker = TrafficTracker(Config(time_window=1, history_window=60, log_to_file=False))
    tracker.add_local_network("192.168.1.50")
    return tracker


def test_quiet_traffic_produces_no_detections():
    detector = make_detector()
    tracker = make_tracker()
    detections = run_tick(detector, tracker, 1000.0, {"1.2.3.4": 5})
    assert detections == []


def test_rate_threshold_triggers_detection():
    detector = make_detector()
    tracker = make_tracker()
    detections = run_tick(detector, tracker, 1000.0, {"1.2.3.4": 30})
    source_hits = [d for d in detections if d.scope == "source" and d.ip == "1.2.3.4"]
    assert len(source_hits) == 1
    assert source_hits[0].rate == 30.0
    assert source_hits[0].threshold == 10.0
    assert source_hits[0].reasons


def test_outlier_rule_uses_all_sources_including_peers():
    """Peers anchor the lower quartile near zero, so few loud attackers stand out."""
    detector = make_detector()
    tracker = make_tracker()
    for peer in ("9.9.9.1", "9.9.9.2"):
        tracker.record(
            PacketEvent(src_ip="192.168.1.50", dst_ip=peer, dst_port=443, size=60), now=999
        )
    rates = {"9.9.9.1": 1, "9.9.9.2": 1, "203.0.113.7": 40, "203.0.113.8": 40, "198.51.100.7": 40}
    detections = run_tick(detector, tracker, 1000.0, rates)
    flagged = {d.ip for d in detections if d.scope == "source"}
    assert flagged == {"203.0.113.7", "203.0.113.8", "198.51.100.7"}


def test_outlier_rule_raises_threshold_on_busy_networks():
    """With many moderately loud sources, only the extreme one is flagged."""
    detector = make_detector()
    tracker = make_tracker()
    rates = {f"10.0.0.{i}": 4 for i in range(8)}
    rates["10.9.9.9"] = 80
    detections = run_tick(detector, tracker, 1000.0, rates)
    flagged = {d.ip for d in detections if d.scope == "source"}
    assert flagged == {"10.9.9.9"}


def test_global_detection_on_volume():
    detector = make_detector()
    tracker = make_tracker()
    detections = run_tick(detector, tracker, 1000.0, {f"10.0.0.{i}": 15 for i in range(5)})
    global_hits = [d for d in detections if d.scope == "global"]
    assert len(global_hits) == 1
    assert global_hits[0].rate == 75.0


def test_global_detection_on_many_sources():
    detector = make_detector(global_rate_threshold=10**6)
    tracker = make_tracker()
    detections = run_tick(detector, tracker, 1000.0, {f"10.0.0.{i}": 2 for i in range(10)})
    assert [d for d in detections if d.scope == "global"]


def test_baseline_does_not_absorb_the_attack():
    """A sustained flood keeps triggering; the baseline only learns from quiet ticks."""
    detector = make_detector()
    tracker = make_tracker()
    flagged = 0
    for tick in range(40):
        detections = run_tick(detector, tracker, 1000.0 + tick, {"1.2.3.4": 30})
        flagged += any(d.ip == "1.2.3.4" for d in detections)
    assert flagged == 40


def test_baseline_adapts_after_attack_stops():
    detector = make_detector()
    tracker = make_tracker()
    for tick in range(10):
        run_tick(detector, tracker, 1000.0 + tick, {"1.2.3.4": 30})
    run_tick(detector, tracker, 1100.0, {"1.2.3.4": 1})
    detections = run_tick(detector, tracker, 1101.0, {"1.2.3.4": 1})
    assert detections == []


def test_peer_traffic_is_never_flagged():
    detector = make_detector()
    tracker = make_tracker()
    tracker.record(
        PacketEvent(src_ip="192.168.1.50", dst_ip="9.9.9.9", dst_port=443, size=60), now=999
    )
    detections = run_tick(detector, tracker, 1000.0, {"9.9.9.9": 50})
    assert detections == []


def test_threat_level_mapping():
    assert threat_level(0.0) == "low"
    assert threat_level(0.3) == "medium"
    assert threat_level(0.6) == "high"
    assert threat_level(0.9) == "critical"


def test_statistics_shape():
    detector = make_detector(ml_enabled=False)
    stats = detector.statistics()
    assert stats["ml_enabled"] is False
    assert stats["baseline_ready"] is False
    assert stats["ticks"] == 0


def test_anomaly_model_trains_and_scores():
    # Train on *varied* normal samples: 60 copies of one identical vector
    # degenerate the forest (every score ~0), which made the old assertion
    # pass via equality without showing any separation.
    import random

    rng = random.Random(42)
    model = AnomalyModel()
    model.MIN_SAMPLES = 50
    centre = [1.0, 2.0, 0.1, 1.0, 1.0, 0.1]
    samples = [[value * rng.uniform(0.85, 1.15) for value in centre] for _ in range(300)]
    model.observe(samples, now=0.0)
    assert model.trained is True
    outlier_score = model.score([9.0, 20.0, 0.9, 8.0, 9.0, 0.9])
    normal_score = model.score(centre)
    assert outlier_score is not None and outlier_score < 0
    assert normal_score is not None and normal_score > outlier_score


def test_feature_vector_fields():
    features = SourceFeatures(
        ip="1.2.3.4",
        events=10,
        rate=2.0,
        unsolicited_events=10,
        unsolicited_rate=2.0,
        bytes=600,
        avg_size=60.0,
        unique_ports=2,
        peak_rate=10,
        syn_ratio=1.0,
        peer=False,
        first_seen=0.0,
        last_seen=1.0,
        total_events=10,
        total_bytes=600,
    )
    vector = feature_vector(features)
    assert len(vector) == 6
    assert all(value == value for value in vector)  # no NaNs
