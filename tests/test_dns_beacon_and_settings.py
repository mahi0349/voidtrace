"""Tests for Phase 12: DNS tunneling, C2 beaconing, allowlist, and live rule tuning."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection import DetectionEngine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Event  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def _ev(idx: int, **overrides) -> Event:
    ts = (
        datetime(2026, 12, 19, 17, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=idx)
    ).isoformat().replace("+00:00", "Z")
    base = {
        "id": f"evt-p12-{idx}",
        "timestamp": ts,
        "src_ip": "10.0.0.22",
        "dst_ip": "10.0.0.2",
        "dst_port": 53,
        "protocol": "UDP",
        "event_type": "dns_query",
        "bytes_in": 90,
        "bytes_out": 150,
        "status": "success",
        "username": None,
        "payload_snippet": None,
    }
    base.update(overrides)
    return Event(**base)


def test_dns_tunneling_detected():
    engine = DetectionEngine()
    engine.initialize()

    suspicious = "a8f3k9z2x7q1m4p6r9w2v5b8n1c4d7e0f3g6h9j2.exfil.test"
    alert = engine.process_event(_ev(1, payload_snippet=suspicious), persist=False)
    assert alert is not None
    assert alert.attack_type == "dns_tunneling"
    assert alert.mitre.technique_id == "T1071.004"


def test_c2_beaconing_detected():
    engine = DetectionEngine()
    engine.initialize()

    alert = None
    # 6 periodic outbound connections exactly every 10 seconds -> jitter CV = 0.0
    for i in range(6):
        res = engine.process_event(
            _ev(
                i * 10,
                dst_ip="198.51.100.222",
                dst_port=443,
                protocol="TCP",
                event_type="connection",
                bytes_out=600,
            ),
            persist=False,
        )
        if res is not None:
            alert = res

    assert alert is not None
    assert alert.attack_type == "c2_beaconing"
    assert alert.mitre.technique_id == "T1071"


def test_allowlist_suppresses_alerts_and_live_rule_tuning(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "p12.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        # Allowlist a scanner IP
        add = client.post("/api/allowlist", json={"ip": "203.0.113.250", "note": "Authorized scanner"})
        assert add.status_code == 200
        assert len(client.get("/api/allowlist").json()) == 1

        # Ingest obvious SQLi from allowlisted IP -> 0 alerts
        ing = client.post(
            "/api/events/ingest",
            json={
                "events": [
                    {
                        "id": "evt-allow-1",
                        "timestamp": "2026-12-19T17:10:00Z",
                        "src_ip": "203.0.113.250",
                        "dst_ip": "10.0.0.5",
                        "dst_port": 80,
                        "protocol": "TCP",
                        "event_type": "http_request",
                        "bytes_in": 200,
                        "bytes_out": 200,
                        "status": "fail",
                        "payload_snippet": "GET /?q=' OR 1=1--",
                    }
                ]
            },
        )
        assert ing.status_code == 200
        assert ing.json()["allowlisted"] == 1
        assert ing.json()["alerts_triggered"] == 0

        # Live rule tuning bounds & update
        assert client.put("/api/settings/rules", json={"brute_force_min_failed": 1}).status_code == 422
        upd = client.put("/api/settings/rules", json={"brute_force_min_failed": 7})
        assert upd.status_code == 200
        assert upd.json()["brute_force"]["min_failed_logins"] == 7

        # Cleanup allowlist
        assert client.delete("/api/allowlist/203.0.113.250").status_code == 200
