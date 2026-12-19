"""Audit trail and auto-response settings router."""

from fastapi import APIRouter, Query
from app.db import get_audit_logs, insert_audit_log
from app.models import AuditLogEntry, AutoBlockSetting
from app.response import get_auto_block_critical, set_auto_block_critical

router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/audit", response_model=list[AuditLogEntry])
def list_audit_logs(limit: int = Query(default=200, ge=1, le=1000)) -> list[AuditLogEntry]:
    """Return simulated incident response audit trail entries, newest first."""
    return get_audit_logs(limit=limit)


@router.get("/settings/auto-block", response_model=AutoBlockSetting)
def read_auto_block() -> AutoBlockSetting:
    """Return whether automatic simulated blocking of critical alerts is enabled."""
    return AutoBlockSetting(enabled=get_auto_block_critical())


@router.post("/settings/auto-block", response_model=AutoBlockSetting)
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
