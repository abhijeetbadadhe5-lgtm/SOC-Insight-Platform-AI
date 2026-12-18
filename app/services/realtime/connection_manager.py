import asyncio
import logging
from typing import List

from fastapi import WebSocket

logger = logging.getLogger("soc_insight_ai.realtime")


class ConnectionManager:

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self.lock:
            self.active_connections.append(websocket)
        logger.info(f"Dashboard client connected. Total clients: {len(self.active_connections)}")

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self.lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
        logger.info(f"Dashboard client disconnected. Total clients: {len(self.active_connections)}")

    async def broadcast(self, message: dict) -> None:
        dead_connections = []
        async with self.lock:
            connections = list(self.active_connections)

        for connection in connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.warning(f"Failed to push to a dashboard client, dropping it: {e}")
                dead_connections.append(connection)

        if dead_connections:
            async with self.lock:
                for connection in dead_connections:
                    if connection in self.active_connections:
                        self.active_connections.remove(connection)

    def connection_count(self) -> int:
        return len(self.active_connections)


manager = ConnectionManager()