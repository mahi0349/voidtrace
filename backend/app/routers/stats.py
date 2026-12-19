"""Dashboard statistics router."""

from fastapi import APIRouter
from app.db import get_stats_data
from app.models import StatsResponse

router = APIRouter(prefix="/api", tags=["stats"])


@router.get("/stats", response_model=StatsResponse)
def get_stats() -> StatsResponse:
    """Return aggregate SOC metrics matching the API contract."""
    return get_stats_data()
