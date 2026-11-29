import csv
import io
import json

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import Pagination, pagination
from ..models import AuditLog
from ..schemas import AuditLogOut, Page

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


def _query(q, action, repository_id):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.like(f"{action}%"))
    if repository_id:
        stmt = stmt.where(AuditLog.repository_id == repository_id)
    if q:
        stmt = stmt.where(or_(AuditLog.action.ilike(f"%{q}%"), AuditLog.actor.ilike(f"%{q}%"),
                              AuditLog.entity_type.ilike(f"%{q}%"), AuditLog.entity_id == q))
    return stmt


@router.get("", response_model=Page[AuditLogOut])
def list_audit_logs(q: str | None = None, action: str | None = None, repository_id: str | None = None,
                    p: Pagination = Depends(pagination), db: Session = Depends(get_db)):
    stmt = _query(q, action, repository_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(AuditLog.created_at.desc()).offset(p.offset).limit(p.page_size)).all()
    return Page(items=items, total=total, page=p.page, page_size=p.page_size)


@router.get("/export")
def export_audit_logs(format: str = Query("csv", pattern="^(csv|json)$"), q: str | None = None,
                      action: str | None = None, repository_id: str | None = None, db: Session = Depends(get_db)):
    rows = [AuditLogOut.model_validate(r).model_dump(mode="json")
            for r in db.scalars(_query(q, action, repository_id).order_by(AuditLog.created_at.desc()).limit(50000))]
    if format == "json":
        return Response(json.dumps(rows, indent=2), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=sentinelforge-audit.json"})
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(AuditLogOut.model_fields))
    w.writeheader()
    for r in rows:
        r["details"] = json.dumps(r["details"])
        w.writerow(r)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=sentinelforge-audit.csv"})
