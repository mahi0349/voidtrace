"""Alerts query and response router (Phase 0 stub)."""

from typing import Optional
from fastapi import APIRouter, HTTPException, Query
from app.models import Alert, AlertStatus, Severity

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/alerts", response_model=list[Alert])
def list_alerts(
    severity: Optional[Severity] = Query(default=None),
    status: Optional[AlertStatus] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[Alert]:
    """Return detected alerts filtered by severity/status (empty in Phase 0 stub)."""
    _ = (severity, status, limit)
    return []


@router.get("/alerts/{alert_id}", response_model=Alert)
def get_alert(alert_id: str) -> Alert:
    """Return a single alert by ID (stub returns 404 when no alerts exist)."""
    raise HTTPException(
        status_code=404,
        detail=f"Alert '{alert_id}' not found (Phase 0 stub).",
    )


@router.post("/alerts/{alert_id}/block")
def block_alert_source(alert_id: str) -> dict:
    """Simulated containment stub: marks alert source as blocked in DB."""
    return {
        "alert_id": alert_id,
        "status": "blocked",
        "simulated": True,
        "note": "Phase 0 stub: no real network action performed.",
    }


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: str) -> dict:
    """Stub endpoint to mark an alert as resolved."""
    return {
        "alert_id": alert_id,
        "status": "resolved",
        "note": "Phase 0 stub.",
    }
