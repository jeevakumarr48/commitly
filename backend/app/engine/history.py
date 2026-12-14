"""Secrets in git history: keys that were committed and later deleted are still leaked.

Runs `gitleaks git` over the last N commits of a fresh clone (or a local .git). Each hit is compared with the
current code's secret findings and labelled either "still in the code" or "deleted, still in history". Values are
redacted by Gitleaks (--redact) and never stored. No code from the repository is executed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Finding, HistoryAudit, Repository, utcnow
from ..redaction import redact
from ..scanners.adapters import GitleaksAdapter
from ..workspace import WorkspaceError, git_clone, minimal_env

STILL, DELETED = "still_in_code", "deleted_in_history"


def gitleaks_exe() -> str | None:
    return GitleaksAdapter(get_settings().scanner_paths().get("gitleaks")).executable()


def run_gitleaks(exe: str, repo_dir: Path, out_dir: Path, max_commits: int, timeout: int = 300) -> list[dict]:
    report = out_dir / "history.json"
    cmd = [exe, "git", str(Path(repo_dir).resolve()), "--log-opts", f"--max-count={int(max_commits)}", "--report-format", "json",
           "--report-path", str(report), "--redact", "--exit-code", "0", "--no-banner", "--log-level", "error"]
    subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=minimal_env(), cwd=str(out_dir), check=True)
    return json.loads(report.read_text() or "[]") or []


def count_commits(repo_dir: Path, cap: int) -> int:
    out = subprocess.run(["git", "-C", str(repo_dir), "rev-list", "--count", f"--max-count={int(cap)}", "HEAD"],
                         capture_output=True, text=True, timeout=30, env=minimal_env())
    return int(out.stdout.strip() or 0)


def build_items(raw: list[dict], current: set[tuple[str, str]]) -> list[dict]:
    """current: (file_path, rule_id) of open Gitleaks findings in today's code."""
    seen, items = set(), []
    for r in raw:
        key = (r.get("RuleID"), r.get("File"), r.get("StartLine"), r.get("Commit"))
        if key in seen:
            continue
        seen.add(key)
        msg = (r.get("Message") or "").strip().splitlines()
        items.append({
            "rule_id": r.get("RuleID") or "generic-secret",
            "description": r.get("Description") or r.get("RuleID") or "Secret",
            "file": r.get("File"), "line": r.get("StartLine"),
            "commit": (r.get("Commit") or "")[:12], "date": r.get("Date"),
            "message": redact(msg[0][:120]) if msg else None,
            "status": STILL if (r.get("File"), r.get("RuleID")) in current else DELETED,
        })
    items.sort(key=lambda i: i["date"] or "", reverse=True)
    items.sort(key=lambda i: i["status"] != DELETED)  # stable: deleted-but-leaked first, newest first within each
    return items


def current_secret_keys(db: Session, repo_id: str) -> set[tuple[str, str]]:
    rows = db.execute(select(Finding.file_path, Finding.rule_id).where(
        Finding.repository_id == repo_id, Finding.category == "secret", Finding.status == "open")).all()
    return {(f, r) for f, r in rows}


def sample_history_dir(repo: Repository) -> Path:
    return get_settings().data_dir / "sample-history" / repo.id


def ensure_sample_history(repo: Repository) -> Path | None:
    """The bundled samples arrive as ZIPs with no history, so give each a small, labelled one: the code as first
    loaded, then a commit that adds a deploy file with a (fabricated) token, then a commit that deletes it. This is
    the classic leak: the file is gone, the token is not. Built by Commitly itself, so its .git is trusted."""
    d = sample_history_dir(repo)
    if (d / ".git").is_dir():
        return d
    if not (repo.is_demo and repo.workspace_path and Path(repo.workspace_path).is_dir() and shutil.which("git")):
        return None
    shutil.copytree(repo.workspace_path, d, ignore=shutil.ignore_patterns(".git", "node_modules"), dirs_exist_ok=True)
    env = {**minimal_env(), "GIT_AUTHOR_DATE": "2026-11-02T10:00:00Z", "GIT_COMMITTER_DATE": "2026-11-02T10:00:00Z"}
    git = ["git", "-C", str(d), "-c", "user.name=Sample Developer", "-c", "user.email=dev@example.invalid",
           "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]

    def commit(msg: str, date: str) -> None:
        e = {**env, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        subprocess.run([*git, "add", "-A"], check=True, capture_output=True, env=e, timeout=60)
        subprocess.run([*git, "commit", "-q", "-m", msg], check=True, capture_output=True, env=e, timeout=60)

    subprocess.run(["git", "init", "-q", "-b", "main", str(d)], check=True, capture_output=True, env=env, timeout=30)
    commit("Initial import (sample)", "2026-11-02T10:00:00Z")
    leak = d / "deploy" / "release.env"
    leak.parent.mkdir(exist_ok=True)
    # Assembled at runtime so no token-shaped literal sits in Commitly's own source tree. Fabricated, grants nothing.
    leak.write_text("# sample data\nDEPLOY_GITHUB_TOKEN=" + "ghp" + "_" + "SAMPLEhistoryOnlyNotARealToken000000" + "\n")
    commit("Add release deploy settings", "2026-11-09T15:30:00Z")
    leak.unlink()
    commit("Remove deploy settings from the repo", "2026-11-10T09:12:00Z")
    return d


def source_for(repo: Repository) -> str:
    """'clone' for git URLs, 'local' for a bundled sample (history built by Commitly), else '' (ZIP uploads)."""
    if repo.source_type in ("github", "git_url") and (repo.url or "").startswith("https://"):
        return "clone"
    # Never a .git that arrived in an upload: its config is untrusted and git would honour it.
    if repo.is_demo and (repo.workspace_path or (sample_history_dir(repo) / ".git").is_dir()):
        return "local"
    return ""


def run(db: Session, repo: Repository, audit: HistoryAudit) -> HistoryAudit:
    max_commits = audit.max_commits or get_settings().history_max_commits
    exe = gitleaks_exe()
    try:
        if not exe:
            raise WorkspaceError("Gitleaks is not installed on the Commitly host")
        with tempfile.TemporaryDirectory(prefix="commitly-history-") as tmp:
            tmp = Path(tmp)
            mode = source_for(repo)
            if mode == "clone":
                repo_dir = tmp / "src"
                git_clone(repo.url, repo.default_branch, repo_dir, timeout=300, depth=max_commits)
            elif mode == "local":
                repo_dir = ensure_sample_history(repo)
                if repo_dir is None:
                    raise WorkspaceError("Could not build the sample's git history (is git installed?)")
            else:
                raise WorkspaceError("History needs a git repository. Uploaded ZIP files have no commit history.")
            out = tmp / "out"
            out.mkdir()
            raw = run_gitleaks(exe, repo_dir, out, max_commits)
            audit.commits_scanned = count_commits(repo_dir, max_commits)
        audit.items = build_items(raw, current_secret_keys(db, repo.id))
        audit.status = "completed"
    except (WorkspaceError, subprocess.SubprocessError, OSError, ValueError) as e:
        audit.status = "failed"
        audit.error = redact(str(e))[:500] if isinstance(e, WorkspaceError) else f"History scan failed ({type(e).__name__})"
    audit.finished_at = utcnow()
    db.commit()
    return audit


def summary(audit: HistoryAudit | None) -> dict | None:
    if audit is None:
        return None
    items = audit.items or []
    return {"id": audit.id, "status": audit.status, "created_at": audit.created_at, "finished_at": audit.finished_at,
            "commits_scanned": audit.commits_scanned, "max_commits": audit.max_commits, "error": audit.error,
            "deleted_in_history": sum(i["status"] == DELETED for i in items),
            "still_in_code": sum(i["status"] == STILL for i in items), "items": items}
