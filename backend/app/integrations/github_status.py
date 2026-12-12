"""Optional: report the PR gate result back to GitHub as a commit status ("commitly/pr-gate").

Only runs when SF_GITHUB_TOKEN is set. Best effort: a GitHub outage never fails a scan. The token is
sent only to api.github.com and never logged or returned by the API."""
from __future__ import annotations

import json
import logging
import re
import urllib.request

from ..config import get_settings
from ..models import Repository, ScanJob

log = logging.getLogger("commitly.github")
_GH = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
STATE = {"pass": "success", "fail": "failure", "error": "error"}


def owner_repo(url: str | None) -> tuple[str, str] | None:
    m = _GH.match(url or "")
    return (m.group(1), m.group(2)) if m else None


def build_status(scan: ScanJob) -> dict:
    s = scan.summary or {}
    gate = s.get("pr_gate") or {"result": "error", "reasons": ["No result"]}
    desc = f"{s.get('introduced', 0)} new, {s.get('fixed', 0)} fixed. " + "; ".join(gate["reasons"])
    return {"state": STATE.get(gate["result"], "error"), "context": "commitly/pr-gate", "description": desc[:140]}


def report(repo: Repository, scan: ScanJob, opener=urllib.request.urlopen) -> bool:
    token = get_settings().github_token
    pr = (scan.summary or {}).get("pull_request") or {}
    target = owner_repo(repo.url)
    sha = pr.get("head_sha")
    if not (token and target and sha and re.fullmatch(r"[0-9a-f]{40}", sha)):
        return False
    req = urllib.request.Request(f"https://api.github.com/repos/{target[0]}/{target[1]}/statuses/{sha}",
                                 data=json.dumps(build_status(scan)).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                          "User-Agent": "commitly", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with opener(req, timeout=10) as r:
            return 200 <= r.status < 300
    except Exception as e:  # noqa: BLE001 - never let reporting break a scan
        log.warning("Could not post GitHub commit status: %s", type(e).__name__)
        return False
