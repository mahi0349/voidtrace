"""Unit tests for Phase 7 hardened rules: URL-decoded web attacks, chunked exfil, password spraying."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection import DetectionEngine  # noqa: E402
from app.models import Event  # noqa: E402


def _make_event(idx: int, **overrides) -> Event:
    ts = (
        datetime(2026, 12, 19, 13, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=idx)
    ).isoformat().replace("+00:00", "Z")
    base = {
        "id": f"evt-adv-{idx}",
        "timestamp": ts,
        "src_ip": "203.0.113.50",
        "dst_ip": "10.0.0.5",
        "dst_port": 80,
        "protocol": "TCP",
        "event_type": "http_request",
        "bytes_in": 300,
        "bytes_out": 800,
        "status": "fail",
        "username": None,
        "payload_snippet": None,
        "sim_label": None,
    }
    base.update(overrides)
    return Event(**base)


def test_double_url_encoded_web_attacks_detected():
    engine = DetectionEngine()
    engine.initialize()

    encoded_sqli = "GET /login?user=%27%20OR%201%3D1-- HTTP/1.1"
    encoded_xss = "GET /search?q=%253Cscript%253Ealert(1)%253C%252Fscript%253E HTTP/1.1"
    encoded_trav = "GET /files?p=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1"

    for i, (ip, payload) in enumerate(
        [("203.0.113.51", encoded_sqli), ("203.0.113.52", encoded_xss), ("203.0.113.53", encoded_trav)]
    ):
        alert = engine.process_event(
            _make_event(i, src_ip=ip, payload_snippet=payload),
            persist=False,
        )
        assert alert is not None
        assert alert.attack_type == "web_attack"


def test_chunked_slow_data_exfiltration_detected():
    engine = DetectionEngine()
    engine.initialize()

    # Warm adaptive baseline with small normal outbound transfers
    for i in range(6):
        res = engine.process_event(
            _make_event(
                i,
                src_ip="10.0.0.20",
                dst_ip="198.51.100.10",
                dst_port=443,
                event_type="connection",
                status="success",
                bytes_out=3500,
            ),
            persist=False,
        )
        assert res is None

    # 5 chunks of 60KB each (each < 150KB single threshold, cumulative = 300KB >= 250KB)
    triggered = None
    for j in range(5):
        res = engine.process_event(
            _make_event(
                10 + j,
                src_ip="10.0.0.21",
                dst_ip="198.51.100.99",
                dst_port=8443,
                event_type="connection",
                status="success",
                bytes_out=60_000,
            ),
            persist=False,
        )
        if res is not None:
            triggered = res

    assert triggered is not None
    assert triggered.attack_type == "data_exfil"


def test_distributed_password_spraying_detected():
    engine = DetectionEngine()
    engine.initialize()

    ips = ["203.0.113.11", "203.0.113.12", "203.0.113.13", "203.0.113.14", "203.0.113.15", "203.0.113.16"]
    triggered = None
    for i, ip in enumerate(ips):
        res = engine.process_event(
            _make_event(
                i,
                src_ip=ip,
                dst_ip="10.0.0.12",
                dst_port=22,
                event_type="login_attempt",
                status="fail",
                username="admin",
            ),
            persist=False,
        )
        if res is not None:
            triggered = res

    assert triggered is not None
    assert triggered.attack_type == "brute_force"
    assert "Distributed" in triggered.explanation
