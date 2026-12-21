"""Tests for Dynamic Network Security Posture Score and Sandboxed Storage Scanner."""

import base64
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.main import app  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_dynamic_posture_score_drops_and_recovers(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "posture.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        # Clean baseline -> 100 healthy
        st0 = client.get("/api/stats").json()
        assert st0["posture_score"] == 100
        assert st0["posture_status"] == "healthy"

        # Trigger web_attack -> posture drops below 100
        client.post("/api/simulate/start", json={"scenario": "web_attack", "intensity": 5})
        time.sleep(1.5)
        client.post("/api/simulate/stop")
        st1 = client.get("/api/stats").json()
        assert st1["posture_score"] < 100

        # Block or resolve all open alerts -> posture recovers to 100
        for a in client.get("/api/alerts").json():
            client.post(f"/api/alerts/{a['id']}/resolve")
        st2 = client.get("/api/stats").json()
        assert st2["posture_score"] == 100
        assert st2["posture_status"] == "healthy"


def test_storage_scanner_staging_upload_and_quarantine(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "scanner.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        # Scan sandboxed staging directory
        scan = client.post("/api/scanner/scan-staging")
        assert scan.status_code == 200
        body = scan.json()
        assert body["scanned"] >= 5
        assert body["threats_found"] >= 3

        # Scan custom uploaded payload in memory
        payload = base64.b64encode(b"<?php system($_GET['c']); ?>").decode()
        up = client.post(
            "/api/scanner/scan-upload",
            json={"filename": "evil.pdf.php", "content_base64": payload},
        )
        assert up.status_code == 200
        up_data = up.json()
        assert up_data["risk_score"] >= 50

        # Quarantine & restore
        q = client.post(
            "/api/scanner/quarantine",
            json={
                "sha256": up_data["sha256"],
                "filename": up_data["filename"],
                "reason": up_data["findings"][0],
                "risk_score": up_data["risk_score"],
            },
        )
        assert q.status_code == 200
        assert len(client.get("/api/scanner/quarantine").json()) == 1

        rem = client.delete(f"/api/scanner/quarantine/{up_data['sha256']}")
        assert rem.status_code == 200
        assert rem.json()["removed"] is True

