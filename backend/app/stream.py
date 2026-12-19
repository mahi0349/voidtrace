"""WebSocket connection manager for live SOC event, alert, and stats streaming."""

from typing import Any
from fastapi import WebSocket


class ConnectionManager:
    """Tracks active WebSocket clients and broadcasts JSON messages safely."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        """Accept a WebSocket client and register it for broadcasts."""
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket client if present."""
        self._connections.discard(websocket)

    @property
    def active_count(self) -> int:
        """Number of currently connected clients."""
        return len(self._connections)

    async def broadcast(self, msg_type: str, data: Any) -> None:
        """Broadcast {"type": msg_type, "data": data} to all live clients.

        Any client that errors during send is disconnected cleanly so one slow
        or closed tab never interrupts the simulation pipeline.
        """
        if not self._connections:
            return

        payload = {"type": msg_type, "data": data}
        dead: list[WebSocket] = []

        for ws in list(self._connections):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)

        for ws in dead:
            self.disconnect(ws)

    async def close_all(self) -> None:
        """Close all connected WebSocket clients cleanly on shutdown."""
        for ws in list(self._connections):
            try:
                await ws.close(code=1001, reason="Server shutting down")
            except Exception:
                pass
            finally:
                self.disconnect(ws)


# Singleton manager shared by main.py and the background simulator.
ws_manager = ConnectionManager()
