"""Broadcast hub pushing live telemetry, security events, and topology
changes to every connected dashboard client over a single shared WebSocket."""
from __future__ import annotations

import json
import logging
import asyncio

from fastapi import WebSocket

logger = logging.getLogger("securemesh.ws")


class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)

    async def broadcast(self, message: dict) -> None:
        payload = json.dumps(message, default=str)
        async def send(websocket):
            try:
                await asyncio.wait_for(websocket.send_text(payload), timeout=0.5)
                return None
            except Exception:
                return websocket
        stale = await asyncio.gather(*(send(ws) for ws in list(self.active)))
        for websocket in stale:
            if websocket is not None:
                self.disconnect(websocket)


manager = ConnectionManager()
