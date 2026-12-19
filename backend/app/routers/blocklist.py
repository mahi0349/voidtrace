"""Simulated blocklist router backed by SQLite."""

from fastapi import APIRouter
from app.db import get_blocklist, insert_audit_log, remove_from_blocklist
from app.models import BlocklistEntry

router = APIRouter(prefix="/api", tags=["blocklist"])


@router.get("/blocklist", response_model=list[BlocklistEntry])
def list_blocklist() -> list[BlocklistEntry]:
    """Return all IPs currently in the simulated blocklist."""
    return get_blocklist()


@router.delete("/blocklist/{ip}")
def unblock_ip(ip: str) -> dict:
    """Remove an IP from the simulated blocklist and record an audit trail entry."""
    removed = remove_from_blocklist(ip)
    if removed:
        insert_audit_log(
            actor="analyst",
            action="unblock_ip",
            target=ip,
            details=f"Removed {ip} from simulated blocklist; traffic will resume normal monitoring.",
        )
    return {
        "ip": ip,
        "removed": removed,
        "simulated": True,
        "note": (
            f"Removed {ip} from simulated blocklist."
            if removed
            else f"{ip} was not on the blocklist."
        ),
    }
