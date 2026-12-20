"""Tests for Threat-Intel enrichment, Analyst Notes, and Investigating workflow."""

import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.main import app  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_threat_intel_offline_enrichment(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "intel.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        ext = client.get("/api/intel/203.0.113.42")
        assert ext.status_code == 200
        d = ext.json()
        assert d["is_internal"] is False
        assert d["synthetic"] is True
        assert d["asn"].startswith("AS")

        lan = client.get("/api/intel/10.0.0.8")
        assert lan.status_code == 200
        assert lan.json()["is_internal"] is True
        assert lan.json()["badge"] == "Internal Asset"

        assert client.get("/api/intel/not-an-ip").status_code == 400


def test_investigating_status_notes_and_report_inclusion(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "notes.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        client.post("/api/simulate/start", json={"scenario": "web_attack", "intensity": 5})
        time.sleep(1.5)
        client.post("/api/simulate/stop")
        alerts = client.get("/api/alerts").json()
        assert len(alerts) >= 1
        aid = alerts[0]["id"]

        # Move to investigating
        inv = client.post(f"/api/alerts/{aid}/investigate")
        assert inv.status_code == 200
        assert inv.json()["status"] == "investigating"

        # Add analyst note
        note = client.post(
            f"/api/alerts/{aid}/notes",
            json={"author": "soc-lead", "content": "Confirmed SQLi probe against staging web host."},
        )
        assert note.status_code == 200
        assert note.json()["author"] == "soc-lead"

        notes = client.get(f"/api/alerts/{aid}/notes").json()
        assert len(notes) == 1

        # Markdown report includes threat intel & analyst note
        md = client.get(f"/api/alerts/{aid}/report?format=md")
        assert md.status_code == 200
        assert "Confirmed SQLi probe" in md.text
        assert "Analyst Investigation Notes" in md.text

        # JSON report includes threat_intel & notes
        js = client.get(f"/api/alerts/{aid}/report?format=json").json()
        assert "threat_intel" in js
        assert len(js["notes"]) == 1
