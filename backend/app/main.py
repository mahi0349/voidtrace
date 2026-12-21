"""VoidTrace FastAPI application entry point.

Sets up CORS for the Vite dev server, initializes the SQLite database on startup,
mounts all contract REST routers, exposes the live /ws/stream endpoint, and stops
the background simulator cleanly on shutdown.
"""

import logging
import os
from contextlib import asynccontextmanager
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.db import init_db
from app.detection import init_detection
from app.routers import alerts, audit, blocklist, events, health, incidents, scanner, settings, simulate, stats
from app.scanner import ensure_staging_dir
from app.simulator import assert_safe_ip_pools, simulator
from app.stream import ws_manager

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("voidtrace.main")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Validate safe IP pools, initialize DB, train ML on startup; shut down cleanly."""
    assert_safe_ip_pools()
    logger.info("Safety assertion passed: simulator IP pools are strictly private/TEST-NET.")
    init_db()
    ensure_staging_dir()
    init_detection()
    yield
    await simulator.stop()
    await ws_manager.close_all()
    logger.info("VoidTrace shutdown complete.")


app = FastAPI(
    title="VoidTrace API",
    description=(
        "AI-assisted Network Intrusion Detection & Threat Analysis platform "
        "(100% simulated local traffic; safe by design)."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# Allow frontend dev server origins (default localhost:5173)
cors_origins_env = os.getenv(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
)
cors_origins = [o.strip() for o in cors_origins_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)

# Mount REST API routers
app.include_router(health.router)
app.include_router(simulate.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(blocklist.router)
app.include_router(stats.router)
app.include_router(audit.router)
app.include_router(settings.router)
app.include_router(incidents.router)
app.include_router(scanner.router)


@app.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    """WebSocket endpoint pushing {"type": "event"|"alert"|"stats", "data": ...}."""
    await ws_manager.connect(websocket)
    try:
        # Send an immediate snapshot so newly opened dashboards populate right away.
        await websocket.send_json(
            {
                "type": "stats",
                "data": stats.get_stats().model_dump(),
            }
        )
        # Keep the connection open until the client disconnects.
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(websocket)
