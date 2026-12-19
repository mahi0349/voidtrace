"""Health check router."""

import os
from fastapi import APIRouter
from app.models import HealthResponse

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return service health and optional Gemini API configuration flag."""
    return HealthResponse(
        status="ok",
        service="voidtrace-backend",
        phase=5,
        gemini_enabled=bool(os.getenv("GEMINI_API_KEY")),
    )
