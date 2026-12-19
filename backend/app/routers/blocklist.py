"""Simulated blocklist router backed by SQLite."""

from fastapi import APIRouter, Depends
from app.db import get_blocklist, insert_audit_log, remove_from_blocklist
from app.models import BlocklistEntry
from app.security import control_rate_limiter, validate_ip_address

router = APIRouter(prefix="/api", tags=["blocklist"])


@router.get("/blocklist", response_model=list[BlocklistEntry])
def list_blocklist() -> list[BlocklistEntry]:
    """Return all IPs currently in the simulated blocklist."""
    return get_blocklist()


@router.delete(
    "/blocklist/{ip}",
    dependencies=[Depends(control_rate_limiter.check)],
)
def unblock_ip(ip: str) -> dict:
    """Remove a validated IP from the simulated blocklist and record an audit entry."""
    valid_ip = validate_ip_address(ip)
    removed = remove_from_blocklist(valid_ip)
    if removed:
        insert_audit_log(
            actor="analyst",
            action="unblock_ip",
            target=valid_ip,
            details=f"Removed {valid_ip} from simulated blocklist; traffic will resume normal monitoring.",
        )
    return {
        "ip": valid_ip,
        "removed": removed,
        "simulated": True,
        "note": (
            f"Removed {valid_ip} from simulated blocklist."
            if removed
            else f"{valid_ip} was not on the blocklist."
        ),
    }
