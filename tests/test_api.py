"""API integration tests for VoidTrace endpoints, validation, and rate limiting."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.main import app  # noqa: E402
from app.security import control_rate_limiter  # noqa: E402


def test_api_validation_and_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "api_test.db"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        # Validation checks
        assert client.post("/api/simulate/start", json={"scenario": "bad", "intensity": 3}).status_code == 422
        assert client.post("/api/simulate/start", json={"scenario": "normal", "intensity": 99}).status_code == 422
        assert client.delete("/api/blocklist/not-an-ip").status_code == 400

        # Auto-block toggle + reset + audit
        ab = client.post("/api/settings/auto-block", json={"enabled": True})
        assert ab.status_code == 200
        assert ab.json()["enabled"] is True

        rst = client.post("/api/reset")
        assert rst.status_code == 200
        assert rst.json()["status"] == "reset"

        aud = client.get("/api/audit")
        assert aud.status_code == 200
        assert aud.json()[0]["action"] == "reset_demo"


def test_control_rate_limiter(tmp_path, monkeypatch):
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(tmp_path / "ratelimit_test.db"))
    control_rate_limiter._hits.clear()

    with TestClient(app) as client:
        codes = [client.post("/api/simulate/stop").status_code for _ in range(35)]
        assert 429 in codes
