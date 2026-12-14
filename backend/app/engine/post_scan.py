"""Runs after every scan: risk scoring, then release evaluation (when the policy engine is present)."""
from sqlalchemy.orm import Session

from ..models import Repository, ScanJob
from . import risk


def run(db: Session, repo: Repository, scan: ScanJob) -> None:
    db.flush()
    risk.rescore_repository(db, repo)
    try:
        from . import policy
    except ImportError:
        return
    previous = repo.release_status
    ev = policy.evaluate_release(db, repo, scan, actor="system")
    from ..integrations import alerts
    alerts.dispatch(alerts.release_event(repo, previous, ev))
