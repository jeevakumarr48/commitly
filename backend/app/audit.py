from sqlalchemy.orm import Session

from .models import AuditLog


def record(db: Session, action: str, entity_type: str, entity_id: str | None = None, *,
           repository_id: str | None = None, actor: str = "system", details: dict | None = None) -> AuditLog:
    """Append an audit entry. Caller commits. Never put secrets in details."""
    entry = AuditLog(action=action, entity_type=entity_type, entity_id=entity_id,
                     repository_id=repository_id, actor=actor, details=details or {})
    db.add(entry)
    return entry
