"""Events query router."""

from fastapi import APIRouter, Query
from app.db import get_events
from app.models import Event

router = APIRouter(prefix="/api", tags=["events"])


@router.get("/events", response_model=list[Event])
def list_events(
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[Event]:
    """Return recent simulated network events newest-first from SQLite."""
    return get_events(limit=limit)
