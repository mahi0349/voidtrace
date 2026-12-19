"""Grouped multi-stage kill-chain incidents router."""

from datetime import datetime, timezone
from fastapi import APIRouter

from app.db import get_alerts
from app.detection.scoring import score_to_severity

router = APIRouter(prefix="/api", tags=["incidents"])

INCIDENT_WINDOW_SEC = 900.0  # 15 minutes


def _parse_ts(ts: str) -> float:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


@router.get("/incidents")
def list_incidents() -> list[dict]:
    """Group correlated alerts by source IP within 15-minute windows."""
    alerts = get_alerts(limit=500)
    # Sort oldest -> newest for chronological clustering
    alerts_sorted = sorted(alerts, key=lambda a: _parse_ts(a.created_at))

    groups: list[dict] = []
    latest_by_ip: dict[str, dict] = {}

    for alert in alerts_sorted:
        ts = _parse_ts(alert.created_at)
        existing = latest_by_ip.get(alert.src_ip)
        if existing is not None and (ts - existing["_last_ts"]) <= INCIDENT_WINDOW_SEC:
            existing["_last_ts"] = ts
            existing["last_seen"] = alert.created_at
            existing["alerts"].append(alert.model_dump())
            existing["max_risk"] = max(existing["max_risk"], alert.risk_score)
            if alert.mitre.tactic not in existing["tactics"]:
                existing["tactics"].append(alert.mitre.tactic)
            tech_label = f"{alert.mitre.technique_id} {alert.mitre.technique_name}"
            if tech_label not in existing["techniques"]:
                existing["techniques"].append(tech_label)
        else:
            inc = {
                "incident_id": f"inc-{alert.id.removeprefix('alt-')}",
                "src_ip": alert.src_ip,
                "first_seen": alert.created_at,
                "last_seen": alert.created_at,
                "max_risk": alert.risk_score,
                "tactics": [alert.mitre.tactic],
                "techniques": [f"{alert.mitre.technique_id} {alert.mitre.technique_name}"],
                "alerts": [alert.model_dump()],
                "_last_ts": ts,
            }
            groups.append(inc)
            latest_by_ip[alert.src_ip] = inc

    result: list[dict] = []
    for inc in sorted(groups, key=lambda g: g["_last_ts"], reverse=True):
        inc.pop("_last_ts", None)
        inc["severity"] = score_to_severity(inc["max_risk"])
        inc["alert_count"] = len(inc["alerts"])
        inc["is_multi_stage"] = len(inc["tactics"]) >= 2
        statuses = {a["status"] for a in inc["alerts"]}
        if "open" in statuses:
            inc["status"] = "open"
        elif "blocked" in statuses:
            inc["status"] = "blocked"
        else:
            inc["status"] = "resolved"
        result.append(inc)

    return result
