from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import AuditLog, Finding, ReleaseEvaluation, Repository, ScanJob, ScannerExecution

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

# Weighted "security debt" points per open finding. Documented, configurable later.
DEBT_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@router.get("/overview")
def overview(db: Session = Depends(get_db)):
    """All values are computed from the database. Nothing is hardcoded."""
    repo_count = db.scalar(select(func.count(Repository.id))) or 0
    total = db.scalar(select(func.count(Finding.id))) or 0
    open_by_sev = dict(db.execute(
        select(Finding.severity, func.count()).where(Finding.status == "open").group_by(Finding.severity)).all())
    by_status = dict(db.execute(select(Finding.status, func.count()).group_by(Finding.status)).all())
    by_category = dict(db.execute(
        select(Finding.category, func.count()).where(Finding.status == "open").group_by(Finding.category)).all())

    resolved = db.execute(select(Finding.first_seen_at, Finding.resolved_at).where(Finding.resolved_at.is_not(None))).all()
    mttr_hours = None
    if resolved:
        secs = [(_aware(r) - _aware(f)).total_seconds() for f, r in resolved]
        mttr_hours = round(sum(secs) / len(secs) / 3600, 2)

    scores = [s for s in db.scalars(select(Repository.security_score).where(Repository.security_score.is_not(None)))]
    release = dict(db.execute(select(Repository.release_status, func.count())
                              .where(Repository.release_status.is_not(None)).group_by(Repository.release_status)).all())

    latest_eval = {}
    for ev in db.scalars(select(ReleaseEvaluation).where(ReleaseEvaluation.is_simulation.is_(False))
                         .order_by(ReleaseEvaluation.created_at.desc()).limit(500)):
        latest_eval.setdefault(ev.repository_id, ev.readiness_score)

    last_scan = db.scalar(select(ScanJob).order_by(ScanJob.created_at.desc()).limit(1))
    # Scanner health comes from the latest full source scan: PR scans skip scanners on purpose (incremental).
    full = db.scalar(select(ScanJob).where(ScanJob.trigger.not_in(("pull_request", "container")),
                                           ScanJob.status.not_in(("queued", "running"))).order_by(ScanJob.created_at.desc()).limit(1))
    scanner_status = []
    if full:
        scanner_status = [{"scanner": e.scanner, "status": e.status, "findings": e.findings_count,
                           "duration_ms": e.duration_ms}
                          for e in db.scalars(select(ScannerExecution).where(ScannerExecution.scan_id == full.id))]

    events = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(10)).all()
    demo_present = bool(db.scalar(select(func.count(Repository.id)).where(Repository.is_demo.is_(True))))

    return {
        "repositories": repo_count,
        "findings_total": total,
        "open_by_severity": {s: open_by_sev.get(s, 0) for s in DEBT_WEIGHTS},
        "open_by_category": by_category,
        "status_counts": {"open": by_status.get("open", 0), "resolved": by_status.get("resolved", 0),
                          "accepted": by_status.get("accepted", 0), "false_positive": by_status.get("false_positive", 0)},
        "security_debt": sum(DEBT_WEIGHTS.get(s, 0) * c for s, c in open_by_sev.items()),
        "mean_time_to_remediate_hours": mttr_hours,
        "average_security_score": round(sum(scores) / len(scores), 1) if scores else None,
        "release_status_counts": release,
        "average_readiness_score": round(sum(latest_eval.values()) / len(latest_eval), 1) if latest_eval else None,
        "last_scan": {"id": last_scan.id, "status": last_scan.status, "repository_id": last_scan.repository_id,
                      "created_at": last_scan.created_at} if last_scan else None,
        "scanner_status": scanner_status,
        "recent_events": [{"id": e.id, "action": e.action, "entity_type": e.entity_type, "entity_id": e.entity_id,
                           "repository_id": e.repository_id, "actor": e.actor, "created_at": e.created_at}
                          for e in events],
        "demo_data_present": demo_present,
        "demo_mode": get_settings().demo_mode,
    }


@router.get("/trends")
def trends(repository_id: str | None = Query(None, max_length=32), days: int = Query(90, ge=1, le=365),
           bucket: str = Query("auto", pattern="^(auto|day|week)$"), db: Session = Depends(get_db)):
    """Posture over time, from data recorded at each scan: security score after every scan, findings
    introduced vs fixed per day or week, and mean time to remediate. Pull-request scans are excluded."""
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)

    scans = db.scalars(select(ScanJob).where(ScanJob.trigger.not_in(("pull_request", "container")),
                                             ScanJob.status.in_(("completed", "partial")), ScanJob.finished_at.is_not(None))
                       .order_by(ScanJob.finished_at)).all()
    latest: dict[str, float] = {}
    score_series = []
    for s in scans:
        p = (s.summary or {}).get("posture") or {}
        if p.get("security_score") is None or (repository_id and s.repository_id != repository_id):
            continue
        latest[s.repository_id] = p["security_score"]
        if _aware(s.finished_at) >= since:
            score_series.append({"t": _aware(s.finished_at).isoformat(), "scan_id": s.id, "repository_id": s.repository_id,
                                 "score": round(sum(latest.values()) / len(latest), 1), "open_total": p.get("open_total"),
                                 "release_status": p.get("release_status")})

    q = select(Finding)
    if repository_id:
        q = q.where(Finding.repository_id == repository_id)
    findings = db.scalars(q).all()
    introduced = [_aware(f.first_seen_at) for f in findings if f.first_seen_at and _aware(f.first_seen_at) >= since]
    fixed = [(f, _aware(f.resolved_at)) for f in findings if f.status == "resolved" and f.resolved_at and _aware(f.resolved_at) >= since]
    span = max([*(introduced or [now]), *[t for _, t in fixed]]) - min([*(introduced or [now]), *[t for _, t in fixed]])
    size = bucket if bucket != "auto" else ("day" if span <= timedelta(days=14) else "week")

    def key(t: datetime) -> str:
        d = t.date()
        return (d - timedelta(days=d.weekday())).isoformat() if size == "week" else d.isoformat()

    buckets: dict[str, dict] = {}
    for t in introduced:
        buckets.setdefault(key(t), {"introduced": 0, "fixed": 0, "ttr": []})["introduced"] += 1
    for f, t in fixed:
        b = buckets.setdefault(key(t), {"introduced": 0, "fixed": 0, "ttr": []})
        b["fixed"] += 1
        b["ttr"].append((t - _aware(f.first_seen_at)).total_seconds() / 3600)
    periods = [{"period": k, "introduced": v["introduced"], "fixed": v["fixed"],
                "mttr_hours": round(sum(v["ttr"]) / len(v["ttr"]), 2) if v["ttr"] else None} for k, v in sorted(buckets.items())]

    ttr_by_sev: dict[str, list[float]] = {}
    for f, t in fixed:
        ttr_by_sev.setdefault(f.severity, []).append((t - _aware(f.first_seen_at)).total_seconds() / 3600)
    all_ttr = [x for v in ttr_by_sev.values() for x in v]
    return {"bucket": size, "days": days, "score_series": score_series, "periods": periods,
            "mttr_hours": round(sum(all_ttr) / len(all_ttr), 2) if all_ttr else None,
            "mttr_by_severity": {k: round(sum(v) / len(v), 2) for k, v in ttr_by_sev.items()},
            "totals": {"introduced": len(introduced), "fixed": len(fixed)}}
