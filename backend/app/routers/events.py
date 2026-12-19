"""Events query and sensor-agnostic batch ingestion router."""

import asyncio
from fastapi import APIRouter, Depends, Query

from app.db import (
    get_events,
    get_stats_data,
    insert_event,
    is_ip_allowlisted,
    is_ip_blocked,
)
from app.detection import process_event
from app.models import Event, EventIngestRequest, EventIngestResponse
from app.security import control_rate_limiter
from app.stream import ws_manager

router = APIRouter(prefix="/api", tags=["events"])


@router.get("/events", response_model=list[Event])
def list_events(
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[Event]:
    """Return recent simulated network events newest-first from SQLite."""
    return get_events(limit=limit)


@router.post(
    "/events/ingest",
    response_model=EventIngestResponse,
    dependencies=[Depends(control_rate_limiter.check)],
)
async def ingest_events(payload: EventIngestRequest) -> EventIngestResponse:
    """Ingest a validated batch of 1-200 external/replay events into the IDS pipeline."""
    blocked_count = 0
    allowlisted_count = 0
    alert_ids: list[str] = []

    for event in payload.events:
        allowlisted = await asyncio.to_thread(is_ip_allowlisted, event.src_ip)
        blocked = False
        if allowlisted:
            allowlisted_count += 1
        else:
            blocked = await asyncio.to_thread(is_ip_blocked, event.src_ip)
            if blocked:
                event = event.model_copy(update={"status": "blocked"})
                blocked_count += 1

        await asyncio.to_thread(insert_event, event)
        alert = None
        if not blocked and not allowlisted:
            alert = await asyncio.to_thread(process_event, event)

        await ws_manager.broadcast("event", event.model_dump())
        if alert is not None:
            if alert.id not in alert_ids:
                alert_ids.append(alert.id)
            await ws_manager.broadcast("alert", alert.model_dump())

    stats_snap = await asyncio.to_thread(get_stats_data)
    await ws_manager.broadcast("stats", stats_snap.model_dump())

    return EventIngestResponse(
        accepted=len(payload.events),
        blocked=blocked_count,
        allowlisted=allowlisted_count,
        alerts_triggered=len(alert_ids),
        alert_ids=alert_ids,
    )
