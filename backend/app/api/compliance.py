from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..engine import compliance
from ..models import Finding, Repository

router = APIRouter(prefix="/api/compliance", tags=["compliance"])


def _open(db: Session, repository_id: str | None):
    q = select(Finding).where(Finding.status == "open")
    if repository_id:
        q = q.where(Finding.repository_id == repository_id)
    return db.scalars(q.order_by(Finding.risk_score.desc())).all()


@router.get("/owasp")
def owasp(repository_id: str | None = Query(None, max_length=32), db: Session = Depends(get_db)):
    """Open findings mapped to OWASP Top 10 (2021), plus CWE Top 25 (2024) occurrences."""
    return compliance.report(_open(db, repository_id))


@router.get("/owasp/report.html", response_class=HTMLResponse)
def owasp_report(repository_id: str | None = Query(None, max_length=32), db: Session = Depends(get_db)):
    repo = db.get(Repository, repository_id) if repository_id else None
    title = f"OWASP Top 10 report: {repo.name}" if repo else "OWASP Top 10 report: all repositories"
    html = compliance.to_html(compliance.report(_open(db, repository_id)), title, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return HTMLResponse(html, headers={"Content-Disposition": 'attachment; filename="commitly-owasp-report.html"'})
