"""GitHub webhook receiver: continuous scanning on push and pull request.

Security: every delivery must carry a valid X-Hub-Signature-256 (HMAC-SHA256 of the raw body with
SF_GITHUB_WEBHOOK_SECRET, compared in constant time). Without a configured secret the endpoint is
disabled. Payloads are size-capped, replayed delivery ids are ignored, only https://github.com
repositories already registered in Commitly are scanned, and the payload is never executed."""
import hashlib
import hmac
import json
import re
from collections import OrderedDict

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..database import get_db
from ..models import Repository, ScanJob
from .scans import ACTIVE, _start_scan

router = APIRouter(tags=["webhooks"])
MAX_BODY = 2 * 1024 * 1024
PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
_seen: OrderedDict[str, None] = OrderedDict()
_BRANCH = re.compile(r"^[\w.\-/]{1,100}$")


def norm_url(u: str | None) -> str:
    return (u or "").strip().lower().removesuffix("/").removesuffix(".git")


def verify(secret: str, body: bytes, signature: str | None) -> bool:
    if not signature or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def _find_repo(db: Session, payload: dict) -> Repository | None:
    r = payload.get("repository") or {}
    urls = {norm_url(r.get("html_url")), norm_url(r.get("clone_url"))} - {""}
    for repo in db.scalars(select(Repository).where(Repository.source_type.in_(("github", "git_url")))):
        if norm_url(repo.url) in urls:
            return repo
    return None


@router.post("/api/webhooks/github", status_code=202)
async def github_webhook(request: Request, x_github_event: str = Header(...), x_github_delivery: str = Header(..., max_length=100),
                         x_hub_signature_256: str | None = Header(None), db: Session = Depends(get_db)):
    secret = get_settings().github_webhook_secret
    if not secret:
        raise HTTPException(503, "GitHub webhooks are disabled: set SF_GITHUB_WEBHOOK_SECRET")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "Payload too large")
    if not verify(secret, body, x_hub_signature_256):
        raise HTTPException(401, "Invalid signature")
    if x_github_delivery in _seen:
        return {"status": "duplicate"}
    _seen[x_github_delivery] = None
    while len(_seen) > 1000:
        _seen.popitem(last=False)
    try:
        payload = json.loads(body)
    except ValueError as e:
        raise HTTPException(400, "Body is not JSON") from e

    if x_github_event == "ping":
        return {"status": "pong"}
    if x_github_event not in ("push", "pull_request"):
        return {"status": "ignored", "reason": f"event '{x_github_event}' is not handled"}
    repo = _find_repo(db, payload)
    if repo is None:
        return {"status": "ignored", "reason": "repository is not registered in Commitly"}

    if x_github_event == "push":
        branch = (payload.get("ref") or "").removeprefix("refs/heads/")
        if branch != repo.default_branch or payload.get("deleted"):
            return {"status": "ignored", "reason": f"push to '{branch[:100]}', scanning '{repo.default_branch}' only"}
        if db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.status.in_(ACTIVE))):
            return {"status": "busy", "reason": "a scan is already running; the next push will be scanned"}
        scan = _start_scan(db, repo, "github-webhook", trigger="webhook",
                           extra={"push": {"after": (payload.get("after") or "")[:40], "branch": branch}})
        return {"status": "queued", "scan_id": scan.id}

    action = payload.get("action")
    pr = payload.get("pull_request") or {}
    if action not in PR_ACTIONS or pr.get("draft"):
        return {"status": "ignored", "reason": f"pull_request action '{action}'"}
    head = pr.get("head") or {}
    clone_url, head_ref = (head.get("repo") or {}).get("clone_url") or "", head.get("ref") or ""
    if not clone_url.startswith("https://github.com/") or not _BRANCH.match(head_ref):
        raise HTTPException(422, "Unsupported pull request head")
    if db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.status.in_(ACTIVE))):
        return {"status": "busy", "reason": "a scan is already running; push again to rescan"}
    info = {"number": pr.get("number"), "title": (pr.get("title") or "")[:200], "url": pr.get("html_url"),
            "head_ref": head_ref, "head_sha": (head.get("sha") or "")[:40], "clone_url": clone_url,
            "base_ref": ((pr.get("base") or {}).get("ref") or "")[:100]}
    scan = _start_scan(db, repo, "github-webhook", trigger="pull_request", extra={"pull_request": info})
    audit.record(db, "pull_request.received", "scan", scan.id, repository_id=repo.id, actor="github-webhook",
                 details={"number": info["number"], "action": action})
    db.commit()
    return {"status": "queued", "scan_id": scan.id}


@router.get("/api/integrations/github", tags=["webhooks"])
def github_integration_status():
    """What is configured, never the secrets themselves."""
    st = get_settings()
    return {"webhook_enabled": bool(st.github_webhook_secret), "webhook_path": "/api/webhooks/github",
            "events": ["push", "pull_request"], "commit_status_enabled": bool(st.github_token),
            "status_context": "commitly/pr-gate", "pr_max_new_high": st.pr_max_new_high}
