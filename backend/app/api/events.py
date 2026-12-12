"""Real-time stream: Server-Sent Events for scan progress, scanner results and release decisions."""
import asyncio
import json

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import StreamingResponse

from ..events import bus

router = APIRouter(tags=["realtime"])
HEARTBEAT_S = 15


def _frame(ev: dict) -> str:
    return f"id: {ev['id']}\nevent: {ev['type']}\ndata: {json.dumps(ev, default=str)}\n\n"


@router.get("/api/events")
async def stream(request: Request, repository_id: str | None = Query(None, max_length=32),
                 last_event_id: int | None = Header(None)):
    """EventSource endpoint. Reconnecting clients send Last-Event-ID and get the events they missed."""
    sub = bus.subscribe(repository_id)

    async def gen():
        try:
            yield "retry: 3000\n\n"
            for ev in bus.since(last_event_id or 0, repository_id) if last_event_id else []:
                yield _frame(ev)
            while not await request.is_disconnected():
                try:
                    ev = await asyncio.wait_for(sub.queue.get(), timeout=HEARTBEAT_S)
                    yield _frame(ev)
                except TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            bus.unsubscribe(sub)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})


@router.get("/api/events/recent")
def recent(repository_id: str | None = Query(None, max_length=32), limit: int = Query(50, ge=1, le=200)):
    """The latest events, newest first, so a page can show activity before the stream delivers anything."""
    return {"items": list(reversed(bus.since(0, repository_id)))[:limit]}
