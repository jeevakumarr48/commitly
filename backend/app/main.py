import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import audit_logs, autofix, compliance, dashboard, demo, events, findings, policies, repositories, scans, supply_chain, webhooks
from .auth import AuthMiddleware
from .config import get_settings
from .database import SessionLocal, init_db
from .engine.orchestrator import recover_interrupted
from .engine.policy import seed_default_policies

log = logging.getLogger("commitly")
settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    init_db()
    with SessionLocal() as db:
        recover_interrupted(db)
        seed_default_policies(db)
    relay_task = None
    if settings.worker_mode == "external":
        import asyncio
        from .events import relay
        relay_task = asyncio.create_task(relay())
    yield
    if relay_task:
        relay_task.cancel()


app = FastAPI(title="Commitly API", version="0.1.0", lifespan=lifespan,
              description="AI-assisted Secure SDLC orchestration. Interactive docs at /docs.")
app.add_middleware(AuthMiddleware)  # inner: CORS (added next) wraps it, so 401/403 still carry CORS headers
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Content-Type", "Authorization"])


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    # Centralized handler: log server-side, never leak internals to the client.
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/api/health", tags=["system"])
def health():
    from .ai.service import provider_status
    from sqlalchemy import func, select
    from .models import ScanJob
    with SessionLocal() as db:
        queued = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == "queued"))
        running = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == "running"))
    return {"status": "ok", "app": settings.app_name, "ai_provider": provider_status()["active"],
            "worker_mode": settings.worker_mode, "queue": {"queued": queued, "running": running}}


for r in (events.router, autofix.router, compliance.router, webhooks.router, demo.router, policies.router, supply_chain.router, findings.router, scans.router, repositories.router, dashboard.router, audit_logs.router):
    app.include_router(r)
