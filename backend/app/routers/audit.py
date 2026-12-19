"""Audit trail, auto-response settings, and demo reset router."""

from fastapi import APIRouter, Depends, Query
from app.db import (
    get_audit_logs,
    get_stats_data,
    insert_audit_log,
    reset_all_tables,
)
from app.detection import reset_detection_state
from app.explain import clear_explanation_cache
from app.models import AuditLogEntry, AutoBlockSetting
from app.response import get_auto_block_critical, set_auto_block_critical
from app.security import control_rate_limiter
from app.simulator import simulator
from app.stream import ws_manager

router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/audit", response_model=list[AuditLogEntry])
def list_audit_logs(limit: int = Query(default=200, ge=1, le=1000)) -> list[AuditLogEntry]:
    """Return simulated incident response audit trail entries, newest first."""
    return get_audit_logs(limit=limit)


@router.get("/settings/auto-block", response_model=AutoBlockSetting)
def read_auto_block() -> AutoBlockSetting:
    """Return whether automatic simulated blocking of critical alerts is enabled."""
    return AutoBlockSetting(enabled=get_auto_block_critical())


@router.post(
    "/settings/auto-block",
    response_model=AutoBlockSetting,
    dependencies=[Depends(control_rate_limiter.check)],
)
def update_auto_block(payload: AutoBlockSetting) -> AutoBlockSetting:
    """Toggle automatic simulated blocking of critical alerts and audit the change."""
    new_val = set_auto_block_critical(payload.enabled)
    insert_audit_log(
        actor="analyst",
        action="toggle_auto_block",
        target="auto_block_critical",
        details=f"Automatic critical-alert simulated blocking set to {'ON' if new_val else 'OFF'}.",
    )
    return AutoBlockSetting(enabled=new_val)


@router.post(
    "/reset",
    dependencies=[Depends(control_rate_limiter.check)],
)
async def reset_demo_state() -> dict:
    """Stop simulation, clear SQLite tables, reset detection state for a fresh demo."""
    await simulator.stop()
    simulator.recent_events.clear()
    reset_all_tables()
    reset_detection_state()
    clear_explanation_cache()
    set_auto_block_critical(False)
    insert_audit_log(
        actor="analyst",
        action="reset_demo",
        target="all_tables",
        details="Cleared events, alerts, blocklist, and detection windows for a fresh demo.",
    )
    await ws_manager.broadcast("stats", get_stats_data().model_dump())
    return {"status": "reset", "note": "Demo state cleared successfully."}
