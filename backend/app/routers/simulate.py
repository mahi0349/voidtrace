"""Simulation control router."""

from fastapi import APIRouter, Depends
from app.models import SimulateStartRequest, SimulateStatusResponse
from app.security import control_rate_limiter
from app.simulator import simulator

router = APIRouter(prefix="/api/simulate", tags=["simulation"])


@router.post(
    "/start",
    response_model=SimulateStatusResponse,
    dependencies=[Depends(control_rate_limiter.check)],
)
async def start_simulation(req: SimulateStartRequest) -> SimulateStatusResponse:
    """Start (or switch) the background synthetic traffic simulation."""
    return await simulator.start(req.scenario, req.intensity)


@router.post(
    "/stop",
    response_model=SimulateStatusResponse,
    dependencies=[Depends(control_rate_limiter.check)],
)
async def stop_simulation() -> SimulateStatusResponse:
    """Stop the running background traffic simulation cleanly."""
    return await simulator.stop()


@router.get("/status", response_model=SimulateStatusResponse)
def get_simulation_status() -> SimulateStatusResponse:
    """Return current simulation state and generated event count."""
    return simulator.status()
