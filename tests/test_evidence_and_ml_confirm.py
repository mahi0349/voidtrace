"""Tests for Phase 10: 2-window ML confirmation and full evidence drilldown."""

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection import DetectionEngine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Event  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def _ev(idx: int, dst_port: int, bytes_out: int = 200, status: str = "fail") -> Event:
    ts = (
        datetime(2026, 12, 19, 16, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=idx)
    ).isoformat().replace("+00:00", "Z")
    return Event(
        id=f"evt-mlc-{idx}",
        timestamp=ts,
        src_ip="203.0.113.44",
        dst_ip="10.0.0.12",
        dst_port=dst_port,
        protocol="TCP",
        event_type="connection",
        bytes_in=64,
        bytes_out=bytes_out,
        status=status,
    )


def test_ml_only_requires_two_hits_confirmation():
    engine = DetectionEngine()
    engine.initialize()

    # Feed 4 failing events on 4 distinct ports (< port_scan rule threshold of 10).
    # First anomaly hit is suppressed by 2-window confirmation; subsequent hit confirms it.
    hits = []
    for i in range(6):
        a = engine.process_event(_ev(i, dst_port=20 + (i % 4)), persist=False)
        if a is not None:
            hits.append((i, a))

    # Should NOT emit an anomaly alert on the very first single hit at i=0..2
    assert len(engine._ml_confirm_hits.get("203.0.113.44", [])) >= 1
    if hits:
        assert hits[0][1].attack_type == "anomaly"
        assert hits[0][0] >= 1


def test_alert_evidence_endpoint_returns_full_events(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "ev_test.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        assert client.get("/api/alerts/alt-missing/evidence").status_code == 404
        client.post("/api/simulate/start", json={"scenario": "web_attack", "intensity": 5})
        time.sleep(1.5)
        client.post("/api/simulate/stop")
        alerts = client.get("/api/alerts").json()
        assert len(alerts) >= 1
        aid = alerts[0]["id"]
        ev = client.get(f"/api/alerts/{aid}/evidence")
        assert ev.status_code == 200
        rows = ev.json()
        assert len(rows) >= 1
        assert "src_ip" in rows[0] and "dst_port" in rows[0] and "payload_snippet" in rows[0]
