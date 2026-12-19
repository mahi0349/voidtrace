"""Tests for Phase 8: ML feature attribution and false-positive feedback."""

import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection.anomaly import AnomalyDetector  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Event  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_anomaly_detector_returns_top_deviating_features():
    detector = AnomalyDetector()
    detector.train(n_samples=300)

    # Burst of 20 failed events across 15 ports from one IP -> strong anomaly + feature attribution
    res = None
    now = datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    for p in range(20, 40):
        ev = Event(
            id=f"evt-ml-{p}",
            timestamp=now,
            src_ip="203.0.113.77",
            dst_ip="10.0.0.8",
            dst_port=p,
            protocol="TCP",
            event_type="connection",
            bytes_in=64,
            bytes_out=250_000,
            status="fail",
        )
        res = detector.score_event(ev)

    assert res is not None
    assert res.score >= 0.7
    assert len(res.top_features) >= 1
    assert any("σ)" in f for f in res.top_features)


def test_false_positive_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "fp_test.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        # Trigger a web attack via simulate? Better: directly test 404 + real alert via simulator
        assert client.post("/api/alerts/alt-missing/false-positive").status_code == 404
        client.post("/api/simulate/start", json={"scenario": "web_attack", "intensity": 5})
        import time
        time.sleep(1.5)
        client.post("/api/simulate/stop")
        alerts = client.get("/api/alerts").json()
        assert len(alerts) >= 1
        aid = alerts[0]["id"]
        fp = client.post(f"/api/alerts/{aid}/false-positive")
        assert fp.status_code == 200
        assert fp.json()["false_positive"] is True
        aud = client.get("/api/audit").json()
        assert any(row["action"] == "mark_false_positive" for row in aud)
