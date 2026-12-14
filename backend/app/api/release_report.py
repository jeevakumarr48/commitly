"""Release report: one Markdown file with everything a reviewer or auditor needs to sign off a release.

Built only from stored results (no new scan): the verdict and every policy decision with its version, the scan and
scanner versions it is based on, the open issues to fix first, risky licenses, and secrets found in git history.
Markdown renders on GitHub and can be attached to a release or a change ticket. Secret values never appear: findings
are redacted at ingest, and history items carry no values. A SHA-256 of the body lets a reader detect later edits."""
import hashlib
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..engine import history
from ..models import Finding, HistoryAudit, ReleaseEvaluation, ScanJob
from .repositories import get_repo_or_404

router = APIRouter(tags=["release-report"])
VERDICT = {"ready": "Ready to ship", "warnings": "Ship with care", "blocked": "Not ready to ship"}
RESULT = {"pass": "pass", "fail": "**fail**", "warn": "warn", "not_applicable": "n/a"}
SEV = ["critical", "high", "medium", "low", "info"]


def cell(v) -> str:
    return str("" if v is None else v).replace("|", "\\|").replace("\n", " ")[:200]


def build(db: Session, repo) -> str:
    ev = db.scalars(select(ReleaseEvaluation).where(ReleaseEvaluation.repository_id == repo.id, ReleaseEvaluation.is_simulation.is_(False))
                    .order_by(ReleaseEvaluation.created_at.desc()).limit(1)).first()
    scan = db.get(ScanJob, ev.scan_id) if ev and ev.scan_id else None
    open_f = db.scalars(select(Finding).where(Finding.repository_id == repo.id, Finding.status == "open")).all()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# Release report: {cell(repo.name)}", ""]
    if repo.is_demo:
        out += ["> Sample data: an intentionally vulnerable demo app with fabricated credentials. Results are real scanner output.", ""]
    if not ev:
        return "\n".join(out + ["No release evaluation yet. Scan the repository first.", ""])
    out += [f"**Verdict: {VERDICT.get(ev.status, ev.status)}** · readiness {ev.readiness_score}/100 · security score "
            f"{repo.security_score if repo.security_score is not None else 'n/a'}/100", "",
            f"Generated {now} by Commitly from stored results. Evaluated {ev.created_at:%Y-%m-%d %H:%M} UTC.", ""]
    if ev.reasons:
        out += ["## Why", ""] + [f"- {cell(r['text'])} ({r['type'].replace('_', ' ')})" for r in ev.reasons] + [""]
    out += ["## Policy decisions", "", "| Policy | Version | Result | Reason |", "|---|---|---|---|"]
    out += [f"| {cell(d.policy_key)} | v{d.policy_version} | {RESULT.get(d.result, d.result)} | {cell(d.reason)} |"
            for d in sorted(ev.decisions, key=lambda d: d.policy_key)] + [""]
    if scan:
        out += ["## Evidence: the scan behind this verdict", "",
                f"Scan `{scan.id[:12]}` · {scan.trigger} · {scan.status}" + (f" · commit `{scan.commit_sha[:12]}`" if scan.commit_sha else "")
                + (f" · finished {scan.finished_at:%Y-%m-%d %H:%M} UTC" if scan.finished_at else ""), "",
                "| Scanner | Version | Status | Results | Time |", "|---|---|---|---|---|"]
        out += [f"| {e.scanner} | {cell(e.scanner_version)} | {e.status} | {e.findings_count} | "
                f"{'' if e.duration_ms is None else f'{e.duration_ms / 1000:.1f} s'} |" for e in sorted(scan.executions, key=lambda e: e.scanner)] + [""]
    counts = {s: sum(f.severity == s for f in open_f) for s in SEV}
    out += ["## Open issues", "", " · ".join(f"{counts[s]} {s}" for s in SEV) + f" · {len(open_f)} total", ""]
    top = sorted(open_f, key=lambda f: (-(f.risk_score or 0), SEV.index(f.severity) if f.severity in SEV else 9))[:10]
    if top:
        out += ["Fix first (highest risk):", "", "| Risk | Severity | Issue | Where |", "|---|---|---|---|"]
        out += [f"| {f.risk_score if f.risk_score is not None else ''} | {f.severity} | {cell(f.title)} | "
                f"{cell(f.file_path)}{':' + str(f.line) if f.line else ''} |" for f in top] + [""]
    lic = [f for f in open_f if f.category == "license"]
    out += ["## Licenses", ""]
    out += ([f"- {cell(f.title)} ({f.severity})" for f in lic[:20]] if lic else ["No copyleft, source-available or proprietary licenses in open findings."]) + [""]
    ha = db.scalars(select(HistoryAudit).where(HistoryAudit.repository_id == repo.id, HistoryAudit.status == "completed")
                    .order_by(HistoryAudit.created_at.desc()).limit(1)).first()
    out += ["## Secrets in git history", ""]
    if not ha:
        out += ["Not checked." if history.source_for(repo) else "Not applicable: no git history (ZIP upload).", ""]
    else:
        s = history.summary(ha)
        out += [f"{s['commits_scanned']} commits checked on {ha.created_at:%Y-%m-%d}: {s['deleted_in_history']} deleted from the code "
                f"but still in history (rotate these), {s['still_in_code']} still in the code.", ""]
        out += [f"- `{i['commit']}` {cell(i['rule_id'])} in {cell(i['file'])}" for i in s["items"] if i["status"] == history.DELETED][:20] + [""]
    out += ["---", "AI never decides a release in Commitly: the verdict above comes from the versioned policies listed.", ""]
    body = "\n".join(out)
    return body + f"Report SHA-256: `{hashlib.sha256(body.encode()).hexdigest()}`\n"


@router.get("/api/repositories/{repo_id}/release-report.md")
def release_report(repo_id: str, db: Session = Depends(get_db)):
    repo = get_repo_or_404(db, repo_id)
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in repo.name).strip("-")[:60] or "repository"
    return Response(build(db, repo), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="commitly-release-{safe}.md"'})
