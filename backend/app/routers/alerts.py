"""Alerts query, explainability, and simulated incident response router."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query

from app.db import (
    add_to_blocklist,
    get_alert_by_id,
    get_alerts,
    insert_audit_log,
    update_alert_status,
)
from app.explain import get_enhanced_explanation
from app.models import Alert, AlertStatus, Severity
from app.security import control_rate_limiter

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/alerts", response_model=list[Alert])
def list_alerts(
    severity: Optional[Severity] = Query(default=None),
    status: Optional[AlertStatus] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[Alert]:
    """Return detected alerts filtered by optional severity and status."""
    return get_alerts(severity=severity, status=status, limit=limit)


@router.get("/alerts/{alert_id}", response_model=Alert)
def get_alert(alert_id: str) -> Alert:
    """Return a single alert by ID, optionally enhanced via Gemini (cached, 3s timeout)."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )
    enhanced = get_enhanced_explanation(alert)
    if enhanced != alert.explanation:
        return alert.model_copy(update={"explanation": enhanced})
    return alert


@router.post("/alerts/{alert_id}/block", dependencies=[Depends(control_rate_limiter.check)])
def block_alert_source(alert_id: str) -> dict:
    """Simulated containment: add alert source IP to SQLite blocklist and mark alert blocked."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    reason = f"Blocked due to {alert.severity} {alert.attack_type} (risk {alert.risk_score}/100)"
    entry = add_to_blocklist(ip=alert.src_ip, reason=reason, alert_id=alert.id)
    updated = update_alert_status(alert.id, "blocked")
    insert_audit_log(
        actor="analyst",
        action="block_ip",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Simulated block applied. Future events from {alert.src_ip} will be flagged blocked.",
    )
    return {
        "alert_id": alert.id,
        "ip": alert.src_ip,
        "status": updated.status if updated else "blocked",
        "blocklist_entry": entry.model_dump(),
        "simulated": True,
        "note": f"IP {alert.src_ip} added to simulated blocklist. Future traffic from this IP is flagged 'blocked'.",
    }


@router.post("/alerts/{alert_id}/resolve", dependencies=[Depends(control_rate_limiter.check)])
def resolve_alert(alert_id: str) -> dict:
    """Mark an alert as resolved and record an audit log entry."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    updated = update_alert_status(alert.id, "resolved")
    insert_audit_log(
        actor="analyst",
        action="resolve_alert",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Alert {alert.id} ({alert.attack_type}, risk {alert.risk_score}/100) marked resolved.",
    )
    return {
        "alert_id": alert.id,
        "status": updated.status if updated else "resolved",
        "note": f"Alert {alert.id} marked as resolved.",
    }
