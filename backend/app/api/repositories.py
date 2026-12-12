from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..deps import Pagination, current_actor, pagination
from ..models import Repository
from ..schemas import Page, RepositoryCreate, RepositoryOut, RepositoryUpdate

router = APIRouter(prefix="/api/repositories", tags=["repositories"])


def get_repo_or_404(db: Session, repo_id: str) -> Repository:
    repo = db.get(Repository, repo_id)
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return repo


@router.post("", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def create_repository(body: RepositoryCreate, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    url = str(body.url)
    if body.source_type == "github" and not url.startswith("https://github.com/"):
        raise HTTPException(422, "GitHub repositories must use https://github.com/<owner>/<repo>")
    if db.scalar(select(Repository).where(Repository.url == url)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Repository already registered")
    repo = Repository(name=body.name, source_type=body.source_type, url=url, default_branch=body.default_branch,
                      business_criticality=body.business_criticality, internet_facing=body.internet_facing)
    db.add(repo)
    db.flush()
    audit.record(db, "repository.created", "repository", repo.id, repository_id=repo.id, actor=actor,
                 details={"name": repo.name, "source_type": repo.source_type})
    db.commit()
    return repo


@router.get("", response_model=Page[RepositoryOut])
def list_repositories(q: str | None = None, p: Pagination = Depends(pagination), db: Session = Depends(get_db)):
    stmt = select(Repository)
    if q:
        stmt = stmt.where(Repository.name.ilike(f"%{q}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(Repository.created_at.desc()).offset(p.offset).limit(p.page_size)).all()
    return Page(items=items, total=total, page=p.page, page_size=p.page_size)


@router.get("/{repo_id}", response_model=RepositoryOut)
def get_repository(repo_id: str, db: Session = Depends(get_db)):
    return get_repo_or_404(db, repo_id)


@router.patch("/{repo_id}", response_model=RepositoryOut)
def update_repository(repo_id: str, body: RepositoryUpdate, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    repo = get_repo_or_404(db, repo_id)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(repo, k, v)
    audit.record(db, "repository.updated", "repository", repo.id, repository_id=repo.id, actor=actor, details=changes)
    db.commit()
    return repo


@router.delete("/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_repository(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    repo = get_repo_or_404(db, repo_id)
    audit.record(db, "repository.deleted", "repository", repo.id, repository_id=repo.id, actor=actor, details={"name": repo.name})
    db.delete(repo)
    db.commit()


@router.get("/{repo_id}/sarif")
def export_sarif(repo_id: str, db: Session = Depends(get_db)):
    """Open findings as SARIF 2.1.0 (upload to GitHub code scanning, or open in an IDE)."""
    from fastapi.responses import JSONResponse
    from ..models import Finding
    from ..sarif import to_sarif
    repo = get_repo_or_404(db, repo_id)
    rows = db.scalars(select(Finding).where(Finding.repository_id == repo.id, Finding.status == "open")
                      .order_by(Finding.risk_score.desc())).all()
    return JSONResponse(to_sarif(list(rows)), headers={"Content-Disposition": f'attachment; filename="commitly-{repo.id[:8]}.sarif"'})
