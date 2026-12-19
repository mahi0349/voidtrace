"""IsolationForest anomaly detector for VoidTrace.

Trains at startup on synthetic normal 10-second per-source-IP feature windows:
  [event_count, failed_ratio, distinct_ports, distinct_dst_hosts,
   mean_bytes_out, max_bytes_out, request_rate]

At runtime, each source IP's sliding 10-second window is vectorized and mapped
to an explainable anomaly score in [0.0, 1.0]. Never reads `event.sim_label`.
"""

import logging
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.models import Event

logger = logging.getLogger("voidtrace.anomaly")

WINDOW_SECONDS = 10.0
FEATURE_NAMES = [
    "event_count",
    "failed_ratio",
    "distinct_ports",
    "distinct_dst_hosts",
    "mean_bytes_out",
    "max_bytes_out",
    "request_rate",
]


def _parse_ts(ts: str) -> float:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


@dataclass
class AnomalyResult:
    """Result returned when scoring a source IP's current 10-second window."""

    score: float  # Normalized 0.0 (normal) to 1.0 (highly anomalous)
    features: dict[str, float]
    evidence_event_ids: list[str]
    top_features: list[str]


def _generate_normal_training_windows(
    n_samples: int = 800, seed: int = 42
) -> np.ndarray:
    """Generate baseline 10s per-source-IP feature vectors from real normal events."""
    import random
    from app.simulator import _make_normal_event  # lazy import avoids circular dependency

    py_rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)

    # Save & restore global random state so training stays deterministic
    state = random.getstate()
    random.seed(seed)
    rows: list[list[float]] = []
    try:
        for _ in range(n_samples):
            # Simulate a 10-second window for one internal host (1..10 events)
            k = int(py_rng.randint(1, 10))
            evts = [_make_normal_event() for _ in range(k)]
            fail_cnt = sum(1 for e in evts if e.status == "fail")
            ports = len({e.dst_port for e in evts})
            hosts = len({e.dst_ip for e in evts})
            bytes_list = [e.bytes_out for e in evts]
            rows.append(
                [
                    float(k),
                    fail_cnt / k,
                    float(ports),
                    float(hosts),
                    float(np.mean(bytes_list)),
                    float(np.max(bytes_list)),
                    k / WINDOW_SECONDS,
                ]
            )
    finally:
        random.setstate(state)

    # Add tiny jitter to avoid exact discrete collisions in tree splits
    arr = np.array(rows, dtype=float)
    arr[:, 4:6] = np.clip(arr[:, 4:6] + np_rng.normal(0.0, 40.0, size=(n_samples, 2)), 60.0, None)
    return arr


class AnomalyDetector:
    """Sliding-window IsolationForest scorer for behavioral anomaly detection."""

    def __init__(
        self,
        window_seconds: float = WINDOW_SECONDS,
        contamination: float = 0.02,
        random_state: int = 42,
    ) -> None:
        self.window_seconds = window_seconds
        self.contamination = contamination
        self.random_state = random_state

        self._scaler = StandardScaler()
        self._model = IsolationForest(
            n_estimators=120,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self._trained = False
        self._score_min = -0.25
        self._score_max = 0.25
        self.training_stats: dict = {}

        # src_ip -> deque[(ts, event_id, dst_port, dst_ip, bytes_out, is_fail)]
        self._windows: dict[str, deque[tuple[float, str, int, str, int, int]]] = {}

    def train(self, n_samples: int = 800) -> dict:
        """Fit scaler and IsolationForest on synthetic normal traffic windows."""
        X_raw = _generate_normal_training_windows(
            n_samples=n_samples, seed=self.random_state
        )
        X_scaled = self._scaler.fit_transform(X_raw)
        self._model.fit(X_scaled)

        # Calibrate decision_function range from training samples.
        raw_scores = self._model.decision_function(X_scaled)
        self._score_min = float(np.percentile(raw_scores, 1)) - 0.12
        self._score_max = float(np.percentile(raw_scores, 99))
        self._trained = True

        self.training_stats = {
            "samples": int(n_samples),
            "features": FEATURE_NAMES,
            "contamination": self.contamination,
            "decision_min": round(float(raw_scores.min()), 4),
            "decision_mean": round(float(raw_scores.mean()), 4),
            "decision_max": round(float(raw_scores.max()), 4),
        }
        logger.info(
            "IsolationForest trained on %d normal windows (decision mean=%.4f, min=%.4f, max=%.4f)",
            n_samples,
            self.training_stats["decision_mean"],
            self.training_stats["decision_min"],
            self.training_stats["decision_max"],
        )
        return self.training_stats

    def reset(self) -> None:
        """Clear runtime sliding windows without retraining the model."""
        self._windows.clear()

    def score_event(self, event: Event) -> AnomalyResult:
        """Add event to its source IP's 10s window and return a 0-1 anomaly score."""
        if not self._trained:
            self.train()

        ts = _parse_ts(event.timestamp)
        if len(self._windows) >= 2000 and event.src_ip not in self._windows:
            oldest = next(iter(self._windows))
            self._windows.pop(oldest, None)
        window = self._windows.setdefault(event.src_ip, deque())
        cutoff = ts - self.window_seconds
        while window and window[0][0] < cutoff:
            window.popleft()

        is_fail = 1 if event.status == "fail" else 0
        window.append(
            (ts, event.id, event.dst_port, event.dst_ip, event.bytes_out, is_fail)
        )

        event_count = len(window)
        failed_ratio = sum(item[5] for item in window) / event_count
        distinct_ports = len({item[2] for item in window})
        distinct_dst_hosts = len({item[3] for item in window})
        bytes_list = [item[4] for item in window]
        mean_bytes_out = float(np.mean(bytes_list))
        max_bytes_out = float(np.max(bytes_list))
        request_rate = event_count / self.window_seconds

        vec = np.array(
            [
                [
                    float(event_count),
                    failed_ratio,
                    float(distinct_ports),
                    float(distinct_dst_hosts),
                    mean_bytes_out,
                    max_bytes_out,
                    request_rate,
                ]
            ]
        )
        vec_scaled = self._scaler.transform(vec)
        # Higher decision_function = more normal; invert to [0, 1] anomaly score.
        raw = float(self._model.decision_function(vec_scaled)[0])
        denom = max(self._score_max - self._score_min, 1e-6)
        normalized = (self._score_max - raw) / denom
        score = float(np.clip(normalized, 0.0, 1.0))

        # Per-feature z-score attribution (which features deviated most from normal)
        z_scores = vec_scaled[0]
        ranked = sorted(
            zip(FEATURE_NAMES, z_scores),
            key=lambda pair: abs(pair[1]),
            reverse=True,
        )
        top_features = [
            f"{name} ({z:+.1f}σ)"
            for name, z in ranked[:3]
            if abs(z) >= 1.5
        ]

        feature_dict = {
            "event_count": float(event_count),
            "failed_ratio": round(failed_ratio, 3),
            "distinct_ports": float(distinct_ports),
            "distinct_dst_hosts": float(distinct_dst_hosts),
            "mean_bytes_out": round(mean_bytes_out, 1),
            "max_bytes_out": round(max_bytes_out, 1),
            "request_rate": round(request_rate, 3),
        }
        evidence = [item[1] for item in list(window)[-10:]]
        return AnomalyResult(
            score=round(score, 3),
            features=feature_dict,
            evidence_event_ids=evidence,
            top_features=top_features,
        )
