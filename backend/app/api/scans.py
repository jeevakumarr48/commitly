import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..database import get_db
from ..deps import Pagination, current_actor, pagination
from ..engine import orchestrator
from ..events import publish
from ..models import Repository, ScanJob, ScannerExecution
from ..scanners import ALL_ADAPTERS, get_adapters
from ..schemas import Page, RepositoryOut, ScanCreate, ScanDetail, ScanOut
from ..workspace import WorkspaceError, extract_zip, repo_workspace
from .repositories import get_repo_or_404

router = APIRouter(tags=["scans"])
ACTIVE = ("queued", "running")


def _start_scan(db: Session, repo: Repository, actor: str, force: bool = False, trigger: str = "manual",
                extra: dict | None = None) -> ScanJob:
    if db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.status.in_(ACTIVE))):
        raise HTTPException(status.HTTP_409_CONFLICT, "A scan is already queued or running for this repository")
    scan = ScanJob(repository_id=repo.id, trigger=trigger, summary={"force": force, **(extra or {})})
    db.add(scan)
    db.flush()
    audit.record(db, "scan.queued", "scan", scan.id, repository_id=repo.id, actor=actor, details={"force": force, **(extra or {})})
    db.commit()
    publish("scan.queued", repo.id, scan_id=scan.id, repository=repo.name, trigger=trigger)
    orchestrator.enqueue(scan.id)
    return scan


@router.post("/api/repositories/{repo_id}/scan", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def trigger_scan(repo_id: str, body: ScanCreate | None = None, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    return _start_scan(db, get_repo_or_404(db, repo_id), actor, force=bool(body and body.force))


async def _save_upload(file: UploadFile) -> Path:
    max_bytes = get_settings().max_upload_mb * 1024 * 1024
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(422, "Only .zip archives are accepted")
    tmp = Path(tempfile.mkstemp(suffix=".zip")[1])
    size = 0
    with open(tmp, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                tmp.unlink(missing_ok=True)
                raise HTTPException(413, f"Archive exceeds {get_settings().max_upload_mb} MB")
            out.write(chunk)
    with open(tmp, "rb") as f:
        if f.read(4) != b"PK\x03\x04":
            tmp.unlink(missing_ok=True)
            raise HTTPException(422, "File is not a ZIP archive")
    return tmp


def _extract(repo: Repository, tmp: Path) -> dict:
    try:
        stats = extract_zip(tmp, repo_workspace(repo.id))
    except WorkspaceError as e:
        raise HTTPException(422, str(e)) from e
    finally:
        tmp.unlink(missing_ok=True)
    repo.workspace_path = str(repo_workspace(repo.id))
    return stats


@router.post("/api/repositories/upload", response_model=RepositoryOut, status_code=201)
async def upload_repository(file: UploadFile = File(...), name: str = Form(..., min_length=1, max_length=200, pattern=r"^[\w.\- /]+$"),
                            business_criticality: str = Form("medium", pattern="^(low|medium|high|critical)$"),
                            internet_facing: bool = Form(False), scan: bool = Form(True),
                            db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    tmp = await _save_upload(file)
    repo = Repository(name=name, source_type="zip", business_criticality=business_criticality, internet_facing=internet_facing)
    db.add(repo)
    db.flush()
    try:
        stats = _extract(repo, tmp)
    except HTTPException:
        db.rollback()
        raise
    audit.record(db, "repository.uploaded", "repository", repo.id, repository_id=repo.id, actor=actor,
                 details={"name": name, **stats})
    db.commit()
    if scan:
        _start_scan(db, repo, actor)
    return repo


@router.post("/api/repositories/{repo_id}/upload", response_model=RepositoryOut)
async def replace_upload(repo_id: str, file: UploadFile = File(...), scan: bool = Form(True),
                         db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Upload a new version of a ZIP-sourced repository (e.g. after remediation) and rescan."""
    repo = get_repo_or_404(db, repo_id)
    if repo.source_type != "zip":
        raise HTTPException(422, "Only ZIP-sourced repositories accept uploads")
    if db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.status.in_(ACTIVE))):
        raise HTTPException(409, "Wait for the running scan to finish before uploading a new version")
    stats = _extract(repo, await _save_upload(file))
    audit.record(db, "repository.reuploaded", "repository", repo.id, repository_id=repo.id, actor=actor, details=stats)
    db.commit()
    if scan:
        _start_scan(db, repo, actor)
    return repo


@router.get("/api/scans", response_model=Page[ScanOut])
def list_scans(repository_id: str | None = None, trigger: str | None = Query(None, pattern="^[a-z_]{1,20}$"),
               p: Pagination = Depends(pagination), db: Session = Depends(get_db)):
    stmt = select(ScanJob)
    if repository_id:
        stmt = stmt.where(ScanJob.repository_id == repository_id)
    if trigger:
        stmt = stmt.where(ScanJob.trigger == trigger)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(ScanJob.created_at.desc()).offset(p.offset).limit(p.page_size)).all()
    return Page(items=items, total=total, page=p.page, page_size=p.page_size)


def _scan_or_404(db: Session, scan_id: str) -> ScanJob:
    scan = db.get(ScanJob, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@router.get("/api/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    return _scan_or_404(db, scan_id)


@router.get("/api/scans/{scan_id}/status")
def scan_status(scan_id: str, db: Session = Depends(get_db)):
    scan = _scan_or_404(db, scan_id)
    return {"id": scan.id, "status": scan.status, "executions": [{"scanner": e.scanner, "status": e.status} for e in scan.executions]}


@router.get("/api/scans/{scan_id}/executions/{execution_id}/raw", response_class=PlainTextResponse)
def raw_output(scan_id: str, execution_id: str, db: Session = Depends(get_db)):
    """Original scanner output (secrets redacted, size-capped) for inspection."""
    ex = db.get(ScannerExecution, execution_id)
    if not ex or ex.scan_id != scan_id or not ex.result:
        raise HTTPException(404, "No stored output for this execution")
    return ex.result.raw_output


@router.get("/api/scanners", tags=["system"])
def list_scanners():
    enabled = {a.name for a in get_adapters()}
    paths = get_settings().scanner_paths()
    out = []
    for name, cls in ALL_ADAPTERS.items():
        a = cls(paths.get(name))
        out.append({"name": name, "description": cls.description, "enabled": name in enabled, "available": a.available(),
                    "version": a.version() if a.available() else None, "install_hint": None if a.available() else cls.install_hint})
    return out
