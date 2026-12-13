from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..deps import Pagination, current_actor, pagination
from ..engine import policy as engine
from ..models import Policy, ReleaseEvaluation, ScanJob
from ..schemas import Page, PolicyIn, PolicyOut, PolicyUpdate, ReleaseEvaluationOut, SimulateRequest
from .repositories import get_repo_or_404

router = APIRouter(tags=["policies"])

PARAM_RULES = {
    "max_findings": {"severities": list, "max_count": int},
    "max_risk": {"min_risk_score": (int, float), "max_count": int},
    "required_scanners": {"scanners": list},
    "prohibited_licenses": {"licenses": list},
    "license_categories": {"categories": list},
}


def _validate_params(rule_type: str, params: dict) -> dict:
    spec = PARAM_RULES.get(rule_type, {})
    unknown = set(params) - set(spec) - {"categories"}
    if unknown:
        raise HTTPException(422, f"Unknown parameter(s) for {rule_type}: {', '.join(sorted(unknown))}")
    for k, typ in spec.items():
        if k in params and not isinstance(params[k], typ):
            raise HTTPException(422, f"Parameter {k} has the wrong type")
    if "severities" in params and not set(params["severities"]) <= set(engine.SEV):
        raise HTTPException(422, "severities must be among " + ", ".join(engine.SEV))
    if rule_type == "license_categories":
        from ..engine.licenses import RISKY
        if not params.get("categories") or not set(params["categories"]) <= set(RISKY):
            raise HTTPException(422, "categories must be a non-empty list among " + ", ".join(RISKY))
    if params.get("max_count", 0) < 0:
        raise HTTPException(422, "max_count must be ≥ 0")
    return params


def _policy(db, pid) -> Policy:
    p = db.get(Policy, pid)
    if not p:
        raise HTTPException(404, "Policy not found")
    return p


@router.get("/api/policies", response_model=list[PolicyOut])
def list_policies(db: Session = Depends(get_db)):
    return db.scalars(select(Policy).order_by(Policy.enabled.desc(), Policy.key)).all()


@router.get("/api/policies/rule-types")
def rule_types():
    return [{"rule_type": k, "description": v, "params": list(PARAM_RULES.get(k, {}))} for k, v in engine.RULE_TYPES.items()]


@router.post("/api/policies", response_model=PolicyOut, status_code=201)
def create_policy(body: PolicyIn, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    if db.scalar(select(Policy).where(Policy.key == body.key)):
        raise HTTPException(409, "Policy key already exists")
    p = Policy(**body.model_dump() | {"params": _validate_params(body.rule_type, body.params)})
    db.add(p)
    db.flush()
    audit.record(db, "policy.created", "policy", p.id, actor=actor, details=body.model_dump())
    db.commit()
    return p


@router.put("/api/policies/{pid}", response_model=PolicyOut)
def update_policy(pid: str, body: PolicyUpdate, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    p = _policy(db, pid)
    changes = body.model_dump(exclude_none=True)
    if "params" in changes:
        _validate_params(p.rule_type, changes["params"])
    before = {k: getattr(p, k) for k in changes}
    for k, v in changes.items():
        setattr(p, k, v)
    p.version += 1
    audit.record(db, "policy.updated", "policy", p.id, actor=actor, details={"before": before, "after": changes, "version": p.version})
    db.commit()
    return p


@router.delete("/api/policies/{pid}", status_code=204)
def delete_policy(pid: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    p = _policy(db, pid)
    audit.record(db, "policy.deleted", "policy", p.id, actor=actor, details={"key": p.key, "name": p.name})
    db.delete(p)
    db.commit()


@router.post("/api/policies/{pid}/simulate")
def simulate_policy(pid: str, body: SimulateRequest, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Evaluate one policy (optionally with draft params/action) against a repository. Changes nothing."""
    p = _policy(db, pid)
    repo = get_repo_or_404(db, body.repository_id)
    params = _validate_params(p.rule_type, body.params) if body.params is not None else p.params
    d = engine.evaluate_policy(db, repo, p.rule_type, params or {})
    action = body.action or p.action
    effect = "none" if d.result != "fail" else {"block": "would block release", "warn": "would add a warning",
                                                "require_approval": "would require approval"}[action]
    audit.record(db, "policy.simulated", "policy", p.id, repository_id=repo.id, actor=actor,
                 details={"result": d.result, "params": params, "action": action})
    db.commit()
    return {"policy_id": p.id, "repository_id": repo.id, "result": d.result, "effect": effect, "reason": d.reason,
            "evidence": d.evidence, "finding_ids": d.finding_ids, "params": params, "action": action}


@router.post("/api/repositories/{repo_id}/evaluate-release", response_model=ReleaseEvaluationOut)
def evaluate_release(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    repo = get_repo_or_404(db, repo_id)
    scan = db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.trigger != "pull_request")
                     .order_by(ScanJob.created_at.desc()).limit(1))
    ev = engine.evaluate_release(db, repo, scan, actor)
    db.commit()
    db.refresh(ev)
    return ev


@router.get("/api/repositories/{repo_id}/release-evaluations", response_model=Page[ReleaseEvaluationOut])
def release_history(repo_id: str, p: Pagination = Depends(pagination), db: Session = Depends(get_db)):
    stmt = select(ReleaseEvaluation).where(ReleaseEvaluation.repository_id == repo_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(ReleaseEvaluation.created_at.desc()).offset(p.offset).limit(p.page_size)).all()
    return Page(items=items, total=total, page=p.page, page_size=p.page_size)
