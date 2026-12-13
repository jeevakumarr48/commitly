"""Scan worker process: `python -m app.worker [--concurrency N]`.

With SF_WORKER_MODE=external the API only queues scans; any number of these processes (on one machine or
several sharing the database) claim them. A claim is one atomic UPDATE, so two workers can never take the
same scan, and a repository never has two scans running at once. Progress events are written to the
database and relayed live by the API. Ctrl+C finishes running scans, then exits."""
from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import select, text

from .config import get_settings
from .database import SessionLocal, engine, init_db
from .events import bus
from .models import ScanJob, utcnow

log = logging.getLogger("commitly.worker")
_CLAIM = text("""
UPDATE scan_jobs SET status = 'running', started_at = :now
WHERE id = (
  SELECT q.id FROM scan_jobs q
  WHERE q.status = 'queued'
    AND q.repository_id NOT IN (SELECT r.repository_id FROM scan_jobs r WHERE r.status = 'running')
  ORDER BY q.created_at LIMIT 1)
AND status = 'queued'
RETURNING id
""")


def claim() -> str | None:
    """Atomically take the oldest queued scan whose repository is idle. None if there is nothing to do."""
    with engine.begin() as conn:
        row = conn.execute(_CLAIM, {"now": utcnow()}).first()
    return row[0] if row else None


def recover_stale(max_age: timedelta) -> int:
    """Scans 'running' far longer than any scan can take belong to a worker that died: mark them failed."""
    n = 0
    with SessionLocal() as db:
        for s in db.scalars(select(ScanJob).where(ScanJob.status == "running", ScanJob.started_at < utcnow() - max_age)):
            s.status, s.error, s.finished_at = "failed", "Worker stopped before the scan finished", utcnow()
            n += 1
        db.commit()
    return n


def main(argv: list[str] | None = None) -> None:
    from .engine.orchestrator import run_scan_safely
    p = argparse.ArgumentParser(description="Commitly scan worker")
    p.add_argument("--concurrency", type=int, default=get_settings().max_concurrent_scans)
    p.add_argument("--poll", type=float, default=0.5, help="seconds between queue checks when idle")
    p.add_argument("--once", action="store_true", help="exit when the queue is empty (CI and benchmarks)")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s worker %(message)s")
    init_db()
    bus.persist = True
    me = f"{socket.gethostname()}:{os.getpid()}"
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    recover_stale(timedelta(seconds=get_settings().scan_timeout_seconds * 8))
    slots = threading.Semaphore(max(1, a.concurrency))
    log.info("%s ready, concurrency %d", me, a.concurrency)

    def job(scan_id: str) -> None:
        try:
            run_scan_safely(scan_id)
        finally:
            slots.release()

    with ThreadPoolExecutor(max_workers=max(1, a.concurrency)) as pool:
        try:
            while not stop.is_set():
                slots.acquire()
                scan_id = claim()
                if scan_id:
                    log.info("%s took scan %s", me, scan_id)
                    pool.submit(job, scan_id)
                    continue
                slots.release()
                if a.once and slots._value == max(1, a.concurrency):  # noqa: SLF001 - idle and queue empty
                    break
                time.sleep(a.poll)
        except KeyboardInterrupt:
            log.info("%s stopping after running scans finish", me)


if __name__ == "__main__":
    main()
