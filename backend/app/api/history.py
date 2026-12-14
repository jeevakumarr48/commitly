"""Secrets in git history (on demand) and alert configuration."""
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit as audit_log
from ..config import get_settings
from ..database import SessionLocal, get_db
from ..deps import current_actor
from ..engine import history
from ..events import publish
from ..integrations import alerts
from ..models import HistoryAudit
from .repositories import get_repo_or_404

router = APIRouter(tags=["history"])


def _latest(db: Session, repo_id: str) -> HistoryAudit | None:
    return db.scalars(select(HistoryAudit).where(HistoryAudit.repository_id == repo_id)
                      .order_by(HistoryAudit.created_at.desc()).limit(1)).first()


@router.get("/api/repositories/{repo_id}/history-secrets")
def get_history(repo_id: str, db: Session = Depends(get_db)):
    repo = get_repo_or_404(db, repo_id)
    return {"available": bool(history.source_for(repo)), "gitleaks": bool(history.gitleaks_exe()),
            "latest": history.summary(_latest(db, repo.id))}


def _run(audit_id: str) -> None:
    db = SessionLocal()
    try:
        a = db.get(HistoryAudit, audit_id)
        repo = get_repo_or_404(db, a.repository_id)
        history.run(db, repo, a)
        s = history.summary(a)
        audit_log.record(db, "history_secrets.scanned", "history_audit", a.id, repository_id=repo.id, actor="system",
                         details={"status": a.status, "commits": a.commits_scanned, "deleted_in_history": s["deleted_in_history"],
                                  "still_in_code": s["still_in_code"]})
        db.commit()
        publish("history.finished", repo.id, repository=repo.name, status=a.status,
                deleted_in_history=s["deleted_in_history"], still_in_code=s["still_in_code"])
    finally:
        db.close()


@router.post("/api/repositories/{repo_id}/history-secrets", status_code=202)
def start_history(repo_id: str, bg: BackgroundTasks, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    repo = get_repo_or_404(db, repo_id)
    if not history.source_for(repo):
        raise HTTPException(400, "History needs a git repository. Uploaded ZIP files have no commit history.")
    last = _latest(db, repo.id)
    if last and last.status == "running":
        raise HTTPException(409, "A history scan is already running for this repository")
    a = HistoryAudit(repository_id=repo.id, status="running", max_commits=get_settings().history_max_commits, items=[])
    db.add(a)
    db.flush()
    audit_log.record(db, "history_secrets.requested", "history_audit", a.id, repository_id=repo.id, actor=actor)
    db.commit()
    bg.add_task(_run, a.id)
    return {"id": a.id, "status": "running"}


@router.get("/api/alerts")
def alert_config():
    return alerts.configured()


@router.post("/api/alerts/test")
def alert_test(actor: str = Depends(current_actor)):
    if not alerts.configured()["enabled"]:
        raise HTTPException(400, "No alert webhook configured. Set SF_ALERT_WEBHOOK_URL (https) on the server.")
    ok = alerts.send({"event": "release.changed", "repository": "commitly-test", "repository_id": None, "previous": "blocked",
                      "status": "ready", "verdict": "Ready to ship", "readiness_score": 100,
                      "reasons": [f"Test alert sent by {actor}"]})
    if not ok:
        raise HTTPException(502, "The webhook did not accept the test alert. Check the URL and the server logs.")
    return {"sent": True}
