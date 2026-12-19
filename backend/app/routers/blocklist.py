"""Simulated blocklist router (Phase 0 stub)."""

from fastapi import APIRouter
from app.models import BlocklistEntry

router = APIRouter(prefix="/api", tags=["blocklist"])


@router.get("/blocklist", response_model=list[BlocklistEntry])
def list_blocklist() -> list[BlocklistEntry]:
    """Return simulated blocked IPs (empty in Phase 0 stub)."""
    return []


@router.delete("/blocklist/{ip}")
def remove_from_blocklist(ip: str) -> dict:
    """Stub endpoint to remove an IP from the simulated blocklist."""
    return {
        "ip": ip,
        "removed": False,
        "simulated": True,
        "note": "Phase 0 stub.",
    }
