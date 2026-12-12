"""One-click auto-fix: preview, download, verify by real rescan, or open a GitHub pull request.
Nothing is ever merged or pushed to the default branch."""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..database import get_db
from ..deps import current_actor
from ..engine import autofix
from ..integrations.github_status import owner_repo
from ..workspace import repo_workspace
from .repositories import get_repo_or_404
from .scans import _start_scan

router = APIRouter(prefix="/api/repositories", tags=["autofix"])


def _fixset(db: Session, repo_id: str):
    repo = get_repo_or_404(db, repo_id)
    if not repo.workspace_path or not Path(repo.workspace_path).is_dir():
        raise HTTPException(409, "Scan the repository first: there is no checked-out source to fix")
    return repo, autofix.build(db, repo)


def _pr_availability(repo) -> str | None:
    if not get_settings().github_token:
        return "Set SF_GITHUB_TOKEN (contents + pull-requests write) to open pull requests"
    if repo.source_type != "github" or not owner_repo(repo.url):
        return "Only GitHub repositories can receive a pull request; download the patch instead"
    return None


@router.get("/{repo_id}/autofix")
def preview(repo_id: str, db: Session = Depends(get_db)):
    repo, fs = _fixset(db, repo_id)
    blocked = _pr_availability(repo)
    return fs.to_dict() | {"can_open_pr": blocked is None, "pr_unavailable_reason": blocked}


@router.get("/{repo_id}/autofix.patch", response_class=PlainTextResponse)
def patch(repo_id: str, db: Session = Depends(get_db)):
    repo, fs = _fixset(db, repo_id)
    if not fs.files:
        raise HTTPException(404, "No automatic fixes available")
    return PlainTextResponse(fs.diff, headers={"Content-Disposition": f'attachment; filename="commitly-autofix-{repo.id[:8]}.patch"'})


@router.post("/{repo_id}/autofix/verify", status_code=202)
def verify(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Applies the fixes to a private copy and runs the differential PR gate on it, so the user sees exactly
    which findings the change set clears (and that it introduces none) before anything leaves Commitly."""
    repo, fs = _fixset(db, repo_id)
    if not fs.files:
        raise HTTPException(404, "No automatic fixes available")
    head = autofix.write_copy(Path(repo.workspace_path), repo_workspace(f"{repo.id}autofix"), fs)
    info = {"number": None, "title": "Commitly auto-fix (verification)", "url": None, "head_ref": "commitly/autofix",
            "base_ref": repo.default_branch, "head_sha": "", "local_path": str(head), "autofix": True}
    scan = _start_scan(db, repo, actor, trigger="pull_request", extra={"pull_request": info})
    audit.record(db, "autofix.verify", "scan", scan.id, repository_id=repo.id, actor=actor,
                 details={"files": sorted(fs.files), "items": len(fs.items)})
    db.commit()
    return {"status": "queued", "scan_id": scan.id, "items": len(fs.items)}


class GitHub:
    """Minimal GitHub REST client. The token goes only to api.github.com and is never logged or returned."""

    def __init__(self, owner: str, name: str, token: str, opener=urllib.request.urlopen):
        self.base = f"https://api.github.com/repos/{owner}/{name}"
        self.token, self.opener = token, opener

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                                              "User-Agent": "commitly", "X-GitHub-Api-Version": "2022-11-28"})
        with self.opener(req, timeout=15) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}


def open_pull_request(gh: GitHub, base_branch: str, fs: autofix.FixSet, db, repo) -> dict:
    """Creates branch commitly/autofix-<ts> from the base branch, commits each fixed file (re-applying the fix
    to GitHub's current copy, so a stale local checkout can't overwrite newer work) and opens a PR."""
    sha = gh.call("GET", f"/git/ref/heads/{urllib.parse.quote(base_branch, safe='/')}")["object"]["sha"]
    branch = f"commitly/autofix-{int(time.time())}"
    gh.call("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})
    committed = []
    for rel in sorted(fs.files):
        cur = gh.call("GET", f"/contents/{urllib.parse.quote(rel)}?ref={urllib.parse.quote(branch, safe='')}")
        remote = base64.b64decode(cur.get("content", "")).decode("utf-8", errors="replace")
        local = (Path(repo.workspace_path) / rel).read_text(encoding="utf-8", errors="replace")
        if remote != local:
            continue  # the file moved on since the scan; skip rather than clobber it
        gh.call("PUT", f"/contents/{urllib.parse.quote(rel)}", {
            "message": f"Commitly auto-fix: {rel}", "branch": branch, "sha": cur["sha"],
            "content": base64.b64encode(fs.files[rel].encode()).decode()})
        committed.append(rel)
    if not committed:
        raise HTTPException(409, "Every file changed on GitHub since the last scan. Rescan, then try again.")
    pr = gh.call("POST", "/pulls", {"title": f"Commitly: fix {sum(len(i.finding_ids) for i in fs.items)} security findings",
                                    "head": branch, "base": base_branch, "body": autofix.pr_body(fs), "draft": False})
    return {"url": pr.get("html_url"), "number": pr.get("number"), "branch": branch, "files": committed}


@router.post("/{repo_id}/autofix/pull-request", status_code=201)
def create_pull_request(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    repo, fs = _fixset(db, repo_id)
    blocked = _pr_availability(repo)
    if blocked:
        raise HTTPException(409, blocked)
    if not fs.files:
        raise HTTPException(404, "No automatic fixes available")
    if not re.fullmatch(r"[\w.\-/]{1,100}", repo.default_branch or ""):
        raise HTTPException(422, "Invalid default branch")
    owner, name = owner_repo(repo.url)
    try:
        out = open_pull_request(GitHub(owner, name, get_settings().github_token, opener=_opener()), repo.default_branch, fs, db, repo)
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"GitHub refused the request (HTTP {e.code}). Check the token's permissions.") from None
    except urllib.error.URLError:
        raise HTTPException(502, "Could not reach GitHub") from None
    audit.record(db, "autofix.pull_request_opened", "repository", repo.id, repository_id=repo.id, actor=actor,
                 details={"url": out["url"], "branch": out["branch"], "files": out["files"]})
    db.commit()
    return out


def _opener():  # seam for tests
    return urllib.request.urlopen
