"""Tests for Phase 13: grouped incident timelines and Markdown/JSON report export."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.main import app  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_incidents_grouping_and_report_export(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "p13.db"))
    control_rate_limiter._hits.clear()

    # Multi-stage events from same attacker: port_scan (10 ports) + SQLi web_attack
    events = []
    for idx, port in enumerate(range(20, 31)):
        events.append(
            {
                "id": f"evt-inc-scan-{idx}",
                "timestamp": f"2026-12-19T18:10:{idx:02d}Z",
                "src_ip": "203.0.113.150",
                "dst_ip": "10.0.0.5",
                "dst_port": port,
                "protocol": "TCP",
                "event_type": "connection",
                "bytes_in": 60,
                "bytes_out": 0,
                "status": "fail",
            }
        )
    events.append(
        {
            "id": "evt-inc-web-1",
            "timestamp": "2026-12-19T18:10:20Z",
            "src_ip": "203.0.113.150",
            "dst_ip": "10.0.0.5",
            "dst_port": 80,
            "protocol": "TCP",
            "event_type": "http_request",
            "bytes_in": 320,
            "bytes_out": 400,
            "status": "fail",
            "payload_snippet": "GET /?id=1 UNION SELECT password FROM users--",
        }
    )

    with TestClient(app) as client:
        assert client.post("/api/events/ingest", json={"events": events}).status_code == 200

        incidents = client.get("/api/incidents").json()
        assert len(incidents) == 1
        inc = incidents[0]
        assert inc["src_ip"] == "203.0.113.150"
        assert inc["is_multi_stage"] is True
        assert len(inc["tactics"]) >= 2

        aid = inc["alerts"][0]["id"]
        md = client.get(f"/api/alerts/{aid}/report?format=md")
        assert md.status_code == 200
        assert "VoidTrace Incident Report" in md.text
        assert "Correlated Evidence Events" in md.text

        js = client.get(f"/api/alerts/{aid}/report?format=json")
        assert js.status_code == 200
        assert "alert" in js.json() and "evidence_events" in js.json()
