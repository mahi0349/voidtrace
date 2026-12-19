"""Explainable 0-100 risk scoring and severity mapping for VoidTrace.

Final score = clamp(
    rule_points       (0..50, based on deterministic rule severity)
  + anomaly_points    (0..25, scaled from IsolationForest 0..1 score)
  + repetition_points (0..15, based on prior alerts from the same source IP)
  + target_points     (0..10, higher for critical assets like DB/SSH/API)
, 0, 100)

Severity bands:
  0-39:  low
  40-69: medium
  70-89: high
  90-100: critical
"""

from typing import Optional

from app.models import ScoreBreakdown, Severity

# Asset criticality scores (matches simulator.INTERNAL_SERVERS ranges).
CRITICAL_TARGETS: dict[str, int] = {
    "10.0.0.8": 10,   # DB server
    "10.0.0.12": 8,   # SSH bastion/server
    "10.0.0.15": 7,   # Internal API
    "10.0.0.5": 6,    # Web server
    "10.0.0.2": 6,    # DNS server
}

CRITICAL_PORTS: dict[int, int] = {
    5432: 10,
    3306: 10,
    22: 8,
    443: 6,
    80: 5,
    53: 5,
}


def compute_target_points(target_ip: Optional[str], target_port: Optional[int]) -> int:
    """Return 0-10 points based on destination host or service criticality."""
    ip_pts = CRITICAL_TARGETS.get(target_ip or "", 0)
    port_pts = CRITICAL_PORTS.get(target_port or -1, 0)
    return min(10, max(ip_pts, port_pts, 3))


def compute_repetition_points(prior_alert_count: int) -> int:
    """Return 0-15 points based on how many alerts this source IP triggered before."""
    if prior_alert_count <= 0:
        return 0
    return min(15, prior_alert_count * 3)


def score_to_severity(score: int) -> Severity:
    """Map numeric risk score (0-100) to severity band."""
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def calculate_risk_score(
    rule_points: int,
    anomaly_score: float,
    prior_alert_count: int,
    target_ip: Optional[str] = None,
    target_port: Optional[int] = None,
    kill_chain_bonus: int = 0,
) -> tuple[int, Severity, ScoreBreakdown]:
    """Compute final 0-100 risk score, severity label, and explainable breakdown."""
    r_pts = max(0, min(50, int(rule_points)))
    a_pts = max(0, min(25, int(round(max(0.0, min(1.0, anomaly_score)) * 25))))
    rep_pts = min(15, compute_repetition_points(prior_alert_count) + max(0, int(kill_chain_bonus)))
    t_pts = compute_target_points(target_ip, target_port)

    total = max(0, min(100, r_pts + a_pts + rep_pts + t_pts))
    severity = score_to_severity(total)
    breakdown = ScoreBreakdown(
        rule_points=r_pts,
        anomaly_points=a_pts,
        repetition_points=rep_pts,
        target_points=t_pts,
    )
    return total, severity, breakdown
