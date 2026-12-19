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
from app.routers import alerts, audit, blocklist, events, health, simulate, stats
from app.simulator import simulator
from app.stream import ws_manager

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize SQLite tables and train IsolationForest on startup."""
    init_db()
    init_detection()
    yield
    await simulator.stop()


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
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount REST API routers
app.include_router(health.router)
app.include_router(simulate.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(blocklist.router)
app.include_router(stats.router)
app.include_router(audit.router)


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
