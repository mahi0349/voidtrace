"""Tests for Phase 11: sensor-agnostic batch ingestion endpoint."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.main import app  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_ingest_sample_jsonl_emits_alerts(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "ingest.db"))
    control_rate_limiter._hits.clear()

    sample_path = REPO_ROOT / "data" / "sample_events.jsonl"
    events = [json.loads(line) for line in sample_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    with TestClient(app) as client:
        # Empty batch rejected
        assert client.post("/api/events/ingest", json={"events": []}).status_code == 422

        res = client.post("/api/events/ingest", json={"events": events})
        assert res.status_code == 200
        data = res.json()
        assert data["accepted"] == len(events)
        assert data["alerts_triggered"] >= 3  # web_attack + brute_force + data_exfil
        assert len(client.get("/api/alerts").json()) >= 3
