"""Detection engine.

Three independent checks run on every analysis tick:

* a per-source rate check against an absolute threshold and against the
  lower quartile of the active sources, so a busy network raises the bar for
  everyone; the quartile is robust unless attackers make up three quarters
  of all sources, and below that the global check takes over;
* an Isolation Forest trained online on per-source feature vectors, which
  adds a signal for unusual traffic that stays below the rate threshold;
* a global volume check on the aggregate unsolicited rate and the number of
  unsolicited sources against a slowly adapting baseline, which catches
  distributed floods whose individual sources stay quiet.

Only unsolicited traffic is considered: replies from hosts this machine
talked to are never reported.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from sklearn.ensemble import IsolationForest

from ddos_detection.config import Config
from ddos_detection.core.traffic import GlobalFeatures, SourceFeatures
from ddos_detection.utils.logger import get_logger

logger = get_logger(__name__)

THREAT_LEVELS = ("low", "medium", "high", "critical")


def threat_level(confidence: float) -> str:
    """Map a 0..1 confidence to a threat level."""
    if confidence < 0.25:
        return "low"
    if confidence < 0.5:
        return "medium"
    if confidence < 0.75:
        return "high"
    return "critical"


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _ewma(previous: float | None, value: float, alpha: float) -> float:
    return value if previous is None else previous + alpha * (value - previous)


def _percentile(values: list[float], fraction: float) -> float:
    """Return the ``fraction`` percentile of ``values`` (0 for empty input)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(int(fraction * len(ordered)), len(ordered) - 1)]


@dataclass(frozen=True, slots=True)
class Detection:
    """One finding produced by the detector."""

    scope: str  # "source" or "global"
    ip: str | None  # source address; None for global detections
    confidence: float  # 0..1
    threat_level: str
    reasons: tuple[str, ...]
    rate: float  # observed events per second
    threshold: float  # threshold that was exceeded
    timestamp: float
    features: SourceFeatures | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "scope": self.scope,
            "ip": self.ip,
            "confidence": round(self.confidence, 3),
            "threat_level": self.threat_level,
            "reasons": list(self.reasons),
            "rate": round(self.rate, 2),
            "threshold": round(self.threshold, 2),
            "timestamp": self.timestamp,
        }


def feature_vector(features: SourceFeatures) -> list[float]:
    """Numeric description of a source used by the Isolation Forest."""
    return [
        math.log1p(features.unsolicited_rate),
        math.log1p(features.unsolicited_rate * features.avg_size),
        min(features.avg_size / 1500.0, 2.0),
        math.log1p(features.unique_ports),
        math.log1p(features.peak_rate),
        features.syn_ratio,
    ]


class AnomalyModel:
    """Isolation Forest trained online on observed per-source feature vectors."""

    MIN_SAMPLES = 200
    RETRAIN_SECONDS = 60.0
    MAX_SAMPLES = 5000
    # Outlier score (absolute decision function) that counts as fully confident.
    FULL_CONFIDENCE_SCORE = 0.15

    def __init__(self) -> None:
        self._samples: deque[list[float]] = deque(maxlen=self.MAX_SAMPLES)
        self._forest: IsolationForest | None = None
        self._trained_at = 0.0
        self._lock = threading.Lock()

    @property
    def trained(self) -> bool:
        return self._forest is not None

    @property
    def sample_count(self) -> int:
        return len(self._samples)

    def observe(self, vectors: Sequence[Sequence[float]], now: float) -> None:
        """Add samples and (re)train once enough data is available."""
        if not vectors:
            return
        with self._lock:
            self._samples.extend(vectors)
            if len(self._samples) >= self.MIN_SAMPLES and (
                self._forest is None or now - self._trained_at >= self.RETRAIN_SECONDS
            ):
                self._train(now)

    def score(self, vector: Sequence[float]) -> float | None:
        """Return an anomaly score (negative = outlier), or None if untrained."""
        with self._lock:
            if self._forest is None:
                return None
            return float(self._forest.decision_function([vector])[0])

    def _train(self, now: float) -> None:
        forest = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=1)
        forest.fit(list(self._samples))
        self._forest = forest
        self._trained_at = now
        logger.info("Anomaly model trained on %d samples", len(self._samples))


class DDoSDetector:
    """Runs the detection checks on each analysis tick."""

    BASELINE_WARMUP_TICKS = 30
    BASELINE_ALPHA = 0.1
    MIN_SOURCES_FOR_OUTLIER_RULE = 5
    # Fraction of the source threshold an ML outlier must reach to be reported.
    ML_RATE_FRACTION = 0.5
    MIN_CONFIDENCE = 0.1

    def __init__(self, config: Config, *, use_model: bool | None = None) -> None:
        """
        Args:
            config: Detection settings.
            use_model: Force the Isolation Forest on or off; defaults to
                ``config.ml_enabled``.
        """
        self.config = config
        enabled = config.ml_enabled if use_model is None else use_model
        self._model = AnomalyModel() if enabled else None
        self._rate_baseline: float | None = None
        self._source_baseline: float | None = None
        self._ticks = 0

    @property
    def baseline_ready(self) -> bool:
        """True once enough ticks were seen for the baseline to be trusted."""
        return self._ticks >= self.BASELINE_WARMUP_TICKS

    def evaluate(
        self,
        sources: Sequence[SourceFeatures],
        global_: GlobalFeatures,
        now: float,
    ) -> list[Detection]:
        """Return the detections for one analysis window.

        The baseline is only updated with traffic that was not flagged, so a
        flood does not become its own "normal".
        """
        candidates = [s for s in sources if not s.peer and s.unsolicited_rate > 0]
        # The relative threshold uses every active source, peers included:
        # peers contribute (near-)zero unsolicited rates, so a small group
        # of loud attackers cannot pull the baseline up to their own level.
        threshold = self._source_threshold(sources)

        detections: list[Detection] = []
        for source in candidates:
            detection = self._check_source(source, threshold, now)
            if detection is not None:
                detections.append(detection)

        global_detection = self._check_global(global_, now)
        if global_detection is not None:
            detections.append(global_detection)

        if self._model is not None:
            # Score first, then learn, so a tick never trains on itself.
            self._model.observe([feature_vector(source) for source in candidates], now)
        self._ticks += 1
        return detections

    def statistics(self) -> dict[str, object]:
        """Detector state for the status endpoint."""
        return {
            "baseline_ready": self.baseline_ready,
            "rate_baseline": None if self._rate_baseline is None else round(self._rate_baseline, 2),
            "source_baseline": None
            if self._source_baseline is None
            else round(self._source_baseline, 2),
            "ml_enabled": self._model is not None,
            "ml_trained": bool(self._model and self._model.trained),
            "ml_samples": self._model.sample_count if self._model else 0,
            "ticks": self._ticks,
        }

    def _source_threshold(self, sources: Sequence[SourceFeatures]) -> float:
        """Return the per-source threshold for this tick.

        The threshold is the absolute configured floor, raised to
        ``quartile_rate * outlier_factor`` when enough sources are active.
        """
        threshold = self.config.rate_threshold
        if len(sources) >= self.MIN_SOURCES_FOR_OUTLIER_RULE:
            baseline = _percentile([source.unsolicited_rate for source in sources], 0.25)
            threshold = max(threshold, baseline * self.config.outlier_factor)
        return threshold

    def _check_source(
        self, source: SourceFeatures, threshold: float, now: float
    ) -> Detection | None:
        rate = source.unsolicited_rate
        reasons: list[str] = []
        confidence = 0.0

        if rate > threshold:
            ratio = rate / threshold
            confidence = _clamp((ratio - 1.0) / 3.0)
            reasons.append(
                f"{rate:.0f} events/s is {ratio:.1f}x the source threshold of {threshold:.0f}"
            )

        if self._model is not None:
            score = self._model.score(feature_vector(source))
            if score is not None and score < 0:
                if reasons:
                    confidence = _clamp(confidence + 0.15)
                    reasons.append(f"isolation forest agrees (score {score:.2f})")
                elif rate >= max(1.0, threshold * self.ML_RATE_FRACTION):
                    confidence = 0.25 + 0.5 * _clamp(-score / AnomalyModel.FULL_CONFIDENCE_SCORE)
                    reasons.append(
                        f"isolation forest outlier (score {score:.2f}) at {rate:.0f} events/s"
                    )

        if not reasons:
            return None
        if source.syn_ratio >= 0.5:
            reasons.append(f"{source.syn_ratio:.0%} of its packets are TCP SYN")
        confidence = max(confidence, self.MIN_CONFIDENCE)
        return Detection(
            "source",
            source.ip,
            confidence,
            threat_level(confidence),
            tuple(reasons),
            rate,
            threshold,
            now,
            source,
        )

    def _check_global(self, global_: GlobalFeatures, now: float) -> Detection | None:
        config = self.config
        rate = global_.unsolicited_rate
        count = global_.unsolicited_sources

        rate_threshold = config.global_rate_threshold
        source_threshold = float(config.global_source_threshold)
        if self.baseline_ready:
            if self._rate_baseline is not None:
                rate_threshold = max(
                    rate_threshold, self._rate_baseline * config.global_rate_multiplier
                )
            if self._source_baseline is not None:
                source_threshold = max(
                    source_threshold, self._source_baseline * config.global_rate_multiplier
                )

        reasons: list[str] = []
        confidence = 0.0
        if rate > rate_threshold:
            ratio = rate / rate_threshold
            confidence = _clamp((ratio - 1.0) / 3.0)
            reasons.append(
                f"total rate {rate:.0f} events/s is {ratio:.1f}x"
                f" the global threshold of {rate_threshold:.0f}",
            )
            if self.baseline_ready and self._rate_baseline is not None:
                reasons.append(f"recent baseline is {self._rate_baseline:.0f} events/s")
        if count > source_threshold:
            reasons.append(
                f"{count} unsolicited sources exceeds the threshold of {source_threshold:.0f}"
            )
            confidence = max(confidence, _clamp((count / source_threshold - 1.0) / 3.0))

        if not reasons:
            self._rate_baseline = _ewma(self._rate_baseline, rate, self.BASELINE_ALPHA)
            self._source_baseline = _ewma(self._source_baseline, count, self.BASELINE_ALPHA)
            return None

        if global_.syn_ratio >= 0.5 and rate > 0:
            reasons.append(f"{global_.syn_ratio:.0%} of unsolicited packets are TCP SYN")
        confidence = max(confidence, self.MIN_CONFIDENCE)
        return Detection(
            "global",
            None,
            confidence,
            threat_level(confidence),
            tuple(reasons),
            rate,
            rate_threshold,
            now,
        )
