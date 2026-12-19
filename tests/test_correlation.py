"""Tests for Phase 9 multi-stage kill-chain correlation."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection import DetectionEngine  # noqa: E402
from app.models import Event  # noqa: E402


def _ev(idx: int, *, event_type: str, dst_port: int, status: str = "fail", payload: str | None = None) -> Event:
    ts = (
        datetime(2026, 12, 19, 15, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=idx)
    ).isoformat().replace("+00:00", "Z")
    return Event(
        id=f"evt-kc-{idx}",
        timestamp=ts,
        src_ip="203.0.113.88",
        dst_ip="10.0.0.5",
        dst_port=dst_port,
        protocol="TCP",
        event_type=event_type,
        bytes_in=200,
        bytes_out=400,
        status=status,
        username="admin" if event_type == "login_attempt" else None,
        payload_snippet=payload,
    )


def test_multi_stage_kill_chain_escalates_risk_and_annotates():
    engine = DetectionEngine()
    engine.initialize()

    # Stage 1: Port Scan (Discovery T1046)
    scan_alert = None
    for idx, p in enumerate(range(20, 32)):
        res = engine.process_event(_ev(idx, event_type="connection", dst_port=p), persist=False)
        if res is not None:
            scan_alert = res
    assert scan_alert is not None

    # Stage 2: Web Attack (Initial Access T1190) from same attacker IP -> kill-chain triggered
    web_alert = engine.process_event(
        _ev(50, event_type="http_request", dst_port=80, payload="GET /?q=' OR 1=1--"),
        persist=False,
    )
    assert web_alert is not None
    assert "Multi-stage kill-chain correlation" in web_alert.explanation
    assert web_alert.score_breakdown.repetition_points >= 10
