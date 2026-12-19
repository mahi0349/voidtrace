"""Core unit tests for Phase 6: rules boundaries, scoring, and alert lifecycle."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.db import init_db, prune_old_events, insert_event, get_events, update_alert_status  # noqa: E402
from app.detection import DetectionEngine  # noqa: E402
from app.detection.scoring import calculate_risk_score, score_to_severity  # noqa: E402
from app.models import Event  # noqa: E402


def _ev(
    idx: int,
    *,
    src_ip: str = "203.0.113.10",
    dst_ip: str = "10.0.0.12",
    dst_port: int = 22,
    event_type: str = "login_attempt",
    status: str = "fail",
    bytes_out: int = 300,
    payload: str | None = None,
    sec_offset: int = 0,
) -> Event:
    ts = (
        datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=sec_offset)
    ).isoformat().replace("+00:00", "Z")
    return Event(
        id=f"evt-test-{idx}",
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol="TCP",
        event_type=event_type,
        bytes_in=200,
        bytes_out=bytes_out,
        status=status,
        username="admin" if event_type == "login_attempt" else None,
        payload_snippet=payload,
        sim_label=None,
    )


def test_brute_force_boundary_4_vs_5_and_success_bonus():
    engine = DetectionEngine()
    engine.initialize()

    # 4 failed logins -> no alert
    for i in range(4):
        assert engine.process_event(_ev(i, sec_offset=i), persist=False) is None

    # 5th failed login -> triggers brute_force
    a5 = engine.process_event(_ev(5, sec_offset=5), persist=False)
    assert a5 is not None
    assert a5.attack_type == "brute_force"
    first_rule_pts = a5.score_breakdown.rule_points

    # Subsequent success -> compromised bonus increases rule points
    a6 = engine.process_event(_ev(6, status="success", sec_offset=6), persist=False)
    assert a6 is not None
    assert a6.id == a5.id  # deduped within cooldown
    assert a6.score_breakdown.rule_points > first_rule_pts


def test_port_scan_boundary_9_vs_10():
    engine = DetectionEngine()
    engine.initialize()

    for p in range(20, 29):  # 9 distinct ports -> rule must NOT fire yet
        res = engine.process_event(
            _ev(p, event_type="connection", dst_port=p, sec_offset=p - 20),
            persist=False,
        )
        assert res is None or res.attack_type != "port_scan"

    # 10th distinct port -> port_scan alert
    res10 = engine.process_event(
        _ev(29, event_type="connection", dst_port=29, sec_offset=10),
        persist=False,
    )
    assert res10 is not None
    assert res10.attack_type == "port_scan"


def test_scoring_clamping_and_severity_bands():
    assert score_to_severity(0) == "low"
    assert score_to_severity(39) == "low"
    assert score_to_severity(40) == "medium"
    assert score_to_severity(69) == "medium"
    assert score_to_severity(70) == "high"
    assert score_to_severity(89) == "high"
    assert score_to_severity(90) == "critical"
    assert score_to_severity(100) == "critical"

    total, sev, bd = calculate_risk_score(
        rule_points=80,  # clamped to 50
        anomaly_score=1.5,  # clamped to 25
        prior_alert_count=10,  # capped at 15
        target_ip="10.0.0.8",  # DB = 10
    )
    assert total == 100
    assert sev == "critical"
    assert bd.rule_points == 50
    assert bd.anomaly_points == 25
    assert bd.repetition_points == 15
    assert bd.target_points == 10


def test_resolved_alert_not_overwritten_and_pruning(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase6.db"
    monkeypatch.setenv("VOIDTRACE_DB_PATH", str(db_file))
    init_db()

    # Insert 15 events and prune to newest 5
    for i in range(15):
        insert_event(_ev(i, sec_offset=i))
    deleted = prune_old_events(max_rows=5)
    assert deleted == 10
    assert len(get_events(limit=50)) == 5

    # Trigger an alert, mark resolved, then send another matching event -> new alert ID
    engine = DetectionEngine()
    engine.initialize()
    a1 = engine.process_event(
        _ev(100, event_type="http_request", dst_port=80, payload="GET /?q=' OR 1=1--", sec_offset=20),
        persist=True,
    )
    assert a1 is not None
    update_alert_status(a1.id, "resolved")

    a2 = engine.process_event(
        _ev(101, event_type="http_request", dst_port=80, payload="GET /?q=<script>alert(1)</script>", sec_offset=21),
        persist=True,
    )
    assert a2 is not None
    assert a2.id != a1.id
