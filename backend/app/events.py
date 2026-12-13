"""In-process event bus for real-time updates (Server-Sent Events).

Scan workers run in threads; subscribers are asyncio queues on the API's event loop. publish() is
thread-safe and never blocks a scan: a slow subscriber drops its oldest events instead of stalling.
Single-process by design; for several API replicas, swap this for Redis pub/sub behind the same API.
"""
from __future__ import annotations

import asyncio
import itertools
import threading
import time
from dataclasses import dataclass, field

_MAX_QUEUE = 500
_RECENT = 200
_ids = itertools.count(1)


@dataclass
class _Sub:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue
    repository_id: str | None = None


@dataclass
class Bus:
    subs: list[_Sub] = field(default_factory=list)
    recent: list[dict] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    persist: bool = False  # set in worker processes: events go to the database for the API to relay

    def publish(self, type_: str, repository_id: str | None = None, **data) -> dict:
        if self.persist:
            _persist(type_, repository_id, data)
        return self.emit(type_, repository_id, **data)

    def emit(self, type_: str, repository_id: str | None = None, **data) -> dict:
        ev = {"id": next(_ids), "type": type_, "repository_id": repository_id, "ts": time.time(), "data": data}
        with self.lock:
            self.recent.append(ev)
            del self.recent[:-_RECENT]
            subs = list(self.subs)
        for s in subs:
            if s.repository_id and repository_id and s.repository_id != repository_id:
                continue
            try:
                s.loop.call_soon_threadsafe(_offer, s.queue, ev)
            except RuntimeError:  # loop closed: subscriber gone
                self.unsubscribe(s)
        return ev

    def subscribe(self, repository_id: str | None = None) -> _Sub:
        s = _Sub(asyncio.get_running_loop(), asyncio.Queue(maxsize=_MAX_QUEUE), repository_id)
        with self.lock:
            self.subs.append(s)
        return s

    def unsubscribe(self, s: _Sub) -> None:
        with self.lock:
            if s in self.subs:
                self.subs.remove(s)

    def since(self, last_id: int, repository_id: str | None = None) -> list[dict]:
        with self.lock:
            return [e for e in self.recent if e["id"] > last_id and (not repository_id or e["repository_id"] in (None, repository_id))]


def _persist(type_: str, repository_id: str | None, data: dict) -> None:
    from .database import SessionLocal
    from .models import EventLog
    try:
        with SessionLocal() as db:
            db.add(EventLog(type=type_, repository_id=repository_id, data=data))
            db.commit()
    except Exception:  # noqa: BLE001 - a lost progress event must never fail a scan
        pass


async def relay(poll: float = 0.2) -> None:
    """API side of external workers: tail event_log into the in-memory bus (and so to every SSE client)."""
    from datetime import timedelta
    from sqlalchemy import delete, func, select
    from .database import SessionLocal
    from .models import EventLog, utcnow
    with SessionLocal() as db:
        last = db.scalar(select(func.max(EventLog.id))) or 0
    n = 0
    while True:
        await asyncio.sleep(poll)
        try:
            with SessionLocal() as db:
                rows = db.scalars(select(EventLog).where(EventLog.id > last).order_by(EventLog.id).limit(500)).all()
                n += 1
                if n % 1500 == 0:  # about every 5 minutes
                    db.execute(delete(EventLog).where(EventLog.created_at < utcnow() - timedelta(hours=1)))
                    db.commit()
        except Exception:  # noqa: BLE001 - database briefly locked; try again next tick
            continue
        for r in rows:
            bus.emit(r.type, r.repository_id, **(r.data or {}))
            last = r.id


def _offer(q: asyncio.Queue, ev: dict) -> None:
    if q.full():
        q.get_nowait()
    q.put_nowait(ev)


bus = Bus()
publish = bus.publish
