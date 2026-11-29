from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..ai import service as ai
from ..database import get_db
from ..deps import Pagination, current_actor, pagination
from ..engine import risk
from ..models import AIAnalysis, Finding, PatchValidation, Repository, SuggestedPatch, utcnow
from ..schemas import (AIAnalysisOut, AIRequest, FindingDetail, FindingOut, FindingUpdate, Page, PatchDecision,
                       SuggestedPatchOut)

router = APIRouter(tags=["findings"])
SEV_ORDER = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Finding.severity, else_=0)
SORTS = {"risk": Finding.risk_score.desc().nulls_last(), "severity": SEV_ORDER.desc(), "newest": Finding.first_seen_at.desc(),
         "last_seen": Finding.last_seen_at.desc(), "file": Finding.file_path.asc()}


def _finding(db: Session, fid: str) -> Finding:
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "Finding not found")
    return f


@router.get("/api/findings", response_model=Page[FindingOut])
def list_findings(repository_id: str | None = None, severity: str | None = None, category: str | None = None,
                  status: str | None = Query(None, pattern="^(open|resolved|accepted|false_positive)$"),
                  scanner: str | None = None, q: str | None = Query(None, max_length=200),
                  sort: str = Query("risk", pattern="^(risk|severity|newest|last_seen|file)$"),
                  p: Pagination = Depends(pagination), db: Session = Depends(get_db)):
    stmt = select(Finding)
    if repository_id:
        stmt = stmt.where(Finding.repository_id == repository_id)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity.split(",")))
    if category:
        stmt = stmt.where(Finding.category.in_(category.split(",")))
    if status:
        stmt = stmt.where(Finding.status == status)
    if scanner:
        stmt = stmt.where(cast(Finding.scanners, String).like(f'%"{scanner}"%'))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Finding.title.ilike(like), Finding.file_path.ilike(like), Finding.rule_id.ilike(like),
                              Finding.cve.ilike(like), Finding.package_name.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(SORTS[sort], Finding.id).offset(p.offset).limit(p.page_size)).all()
    return Page(items=items, total=total, page=p.page, page_size=p.page_size)


@router.get("/api/findings/{fid}", response_model=FindingDetail)
def get_finding(fid: str, db: Session = Depends(get_db)):
    f = _finding(db, fid)
    out = FindingDetail.model_validate(f)
    out.priority = risk.priority_for(f.risk_score) if f.risk_score is not None else None
    out.analyses = [AIAnalysisOut.model_validate(a) for a in db.scalars(
        select(AIAnalysis).where(AIAnalysis.finding_id == fid).order_by(AIAnalysis.created_at.desc()).limit(5))]
    out.patches = [_patch_out(db, x) for x in db.scalars(
        select(SuggestedPatch).where(SuggestedPatch.finding_id == fid).order_by(SuggestedPatch.created_at.desc()).limit(5))]
    return out


def _patch_out(db, x: SuggestedPatch) -> SuggestedPatchOut:
    o = SuggestedPatchOut.model_validate(x)
    o.validations = db.scalars(select(PatchValidation).where(PatchValidation.patch_id == x.id)).all()
    return o


@router.patch("/api/findings/{fid}", response_model=FindingOut)
def update_finding(fid: str, body: FindingUpdate, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    f = _finding(db, fid)
    if body.status in ("accepted", "false_positive") and not body.reason.strip():
        raise HTTPException(422, "A reason is required to accept a risk or mark a false positive")
    old = f.status
    f.status = body.status
    f.resolved_at = utcnow() if body.status == "resolved" else None
    audit.record(db, "finding.status_changed", "finding", f.id, repository_id=f.repository_id, actor=actor,
                 details={"from": old, "to": body.status, "reason": body.reason})
    repo = db.get(Repository, f.repository_id)
    risk.rescore_repository(db, repo)
    from ..engine import policy
    policy.evaluate_release(db, repo, None, actor)  # status changes can unblock (or block) a release
    db.commit()
    return f


@router.post("/api/findings/{fid}/analyze", response_model=AIAnalysisOut)
def analyze_finding(fid: str, body: AIRequest | None = None, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    return ai.analyze(db, _finding(db, fid), actor, (body or AIRequest()).provider)


@router.post("/api/findings/{fid}/remediate", response_model=SuggestedPatchOut)
def remediate_finding(fid: str, body: AIRequest | None = None, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    return _patch_out(db, ai.remediate(db, _finding(db, fid), actor, (body or AIRequest()).provider))


@router.get("/api/patches/{pid}/download")
def download_patch(pid: str, db: Session = Depends(get_db)):
    x = db.get(SuggestedPatch, pid)
    if not x:
        raise HTTPException(404, "Patch not found")
    body = x.diff or f"# {x.summary}\n# Illustrative suggestion (not an applicable patch)\n\n# Before\n{x.before_code or ''}\n\n# After\n{x.after_code or ''}\n"
    return Response(body, media_type="text/x-diff", headers={"Content-Disposition": f"attachment; filename=sentinelforge-{pid[:8]}.patch"})


@router.post("/api/patches/{pid}/decision", response_model=SuggestedPatchOut)
def decide_patch(pid: str, body: PatchDecision, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Human approval of a suggestion. Approval never applies, commits or merges anything."""
    x = db.get(SuggestedPatch, pid)
    if not x:
        raise HTTPException(404, "Patch not found")
    x.approval_status = body.decision
    f = db.get(Finding, x.finding_id)
    audit.record(db, f"remediation.{body.decision}", "patch", x.id, repository_id=f.repository_id if f else None, actor=actor)
    db.commit()
    return _patch_out(db, x)


@router.get("/api/ai/status", tags=["system"])
def ai_status():
    return ai.provider_status()


@router.get("/api/ai/analyses")
def recent_analyses(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    rows = db.execute(select(AIAnalysis, Finding).join(Finding, Finding.id == AIAnalysis.finding_id)
                      .order_by(AIAnalysis.created_at.desc()).limit(limit)).all()
    return [{"id": a.id, "finding_id": f.id, "finding_title": f.title, "severity": f.severity, "repository_id": f.repository_id,
             "provider": a.provider, "model": a.model, "confidence": a.confidence, "summary": a.output.get("explanation", "")[:240],
             "created_at": a.created_at} for a, f in rows]
