import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import audit_logs, autofix, compliance, dashboard, demo, events, findings, history, policies, release_report, repositories, scans, supply_chain, webhooks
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
    if settings.public_demo:
        _seed_public_demo()
    import threading
    threading.Thread(target=_warm_scanner_versions, daemon=True).start()  # first Settings visit is then instant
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


def _warm_scanner_versions() -> None:
    """Probe scanner versions once in the background (each probe can take seconds on a small host); results are cached."""
    from .scanners import ALL_ADAPTERS
    paths = settings.scanner_paths()
    try:
        for name, cls in ALL_ADAPTERS.items():  # one at a time: keeps peak memory low on 512 MB hosts
            a = cls(paths.get(name))
            if a.available():
                a.version()
    except Exception:  # noqa: BLE001 - best effort only
        log.debug("scanner version warm-up failed", exc_info=True)


def _seed_public_demo() -> None:
    """First start of a public demo: load the labeled sample and scan it, so visitors see real results at once."""
    from sqlalchemy import select
    from .models import Repository
    with SessionLocal() as db:
        if db.scalar(select(Repository).limit(1)):
            return
    try:
        from .api.demo import load_sample
        with SessionLocal() as db:
            load_sample(db=db, actor="public-demo")
    except Exception:  # noqa: BLE001 - the demo must still start if the sample cannot be scanned
        log.exception("Could not seed the public demo")


_DEMO_BLOCKED = (("POST", "/api/repositories"), ("POST", "/api/repositories/upload"),
                 ("POST", "/api/policies"))


@app.middleware("http")
async def public_demo_guard(request: Request, call_next):
    """Public demo: visitors can run every sample flow, but cannot register outside code, upload archives,
    delete data, change policies or open GitHub pull requests."""
    if settings.public_demo:
        m, p = request.method, request.url.path.rstrip("/")
        if (m == "DELETE" or (m, p) in _DEMO_BLOCKED or (m in ("PUT", "PATCH") and p.startswith("/api/policies"))
                or p.endswith("/upload") or p.endswith("/autofix/pull-request") or p.endswith("/container-scan") or p == "/api/alerts/test"):
            return JSONResponse(status_code=403, content={"detail": "Disabled in the public demo. Run Commitly yourself to use this (see the README)."})
        if not settings.demo_live_scans and m == "POST" and (p.endswith("/scan") or p.startswith("/api/demo/") or p.endswith("/autofix/verify")
                                                         or p.endswith("/history-secrets")):
            return JSONResponse(status_code=403, content={"detail": "Live scans are off on this free demo host (512 MB). The results shown were "
                                                                    "produced by the real scanners when the demo was built. Run Commitly yourself to scan (see the README)."})
    return await call_next(request)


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
            "worker_mode": settings.worker_mode, "queue": {"queued": queued, "running": running},
            "public_demo": settings.public_demo, "live_scans": not settings.public_demo or settings.demo_live_scans}


_ROUTERS = (history.router, release_report.router, events.router, autofix.router, compliance.router, webhooks.router, demo.router, policies.router, supply_chain.router, findings.router, scans.router, repositories.router, dashboard.router, audit_logs.router)
for r in _ROUTERS:
    app.include_router(r)

if settings.frontend_proxy:  # registered last, so every API route and /docs win
    from .frontend_proxy import mount
    mount(app, settings.frontend_proxy)
