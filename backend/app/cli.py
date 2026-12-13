"""Commitly in CI: scan a checked-out repository, gate the build, and emit SARIF / JSON / Markdown.

    python -m app.cli scan PATH [--baseline BASE_PATH] [--fail-on blocked|warnings|never]
                               [--sarif out.sarif] [--json out.json] [--markdown summary.md]

Without --baseline it evaluates the release policies (Ready / Warnings / Blocked).
With --baseline (the pull request's base branch checked out elsewhere) it runs the differential
pull-request gate: only findings the change INTRODUCES can fail the build.
Runs fully in-process with a throwaway database, so no Commitly server is needed in CI.
Exit codes: 0 pass, 1 gate failed, 2 scan error.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path


def _bootstrap() -> None:
    tmp = tempfile.mkdtemp(prefix="commitly-ci-")
    os.environ.setdefault("SF_DATABASE_URL", f"sqlite:///{tmp}/ci.db")
    os.environ.setdefault("SF_DATA_DIR", f"{tmp}/data")


def _copy_source(src: Path, dest: Path) -> None:
    from .workspace import SKIP_DIRS
    shutil.copytree(src, dest, symlinks=False, ignore=shutil.ignore_patterns(*SKIP_DIRS, ".git"), dirs_exist_ok=True,
                    ignore_dangling_symlinks=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="commitly", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app-dir", type=Path, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("precommit", help="scan staged changes for secrets and critical/high flaws (git hook)")
    pc.add_argument("path", type=Path, nargs="?", default=Path.cwd())
    ih = sub.add_parser("install-hook", help="install the pre-commit hook into a git repository")
    ih.add_argument("path", type=Path, nargs="?", default=Path.cwd())
    sc = sub.add_parser("scan", help="scan a directory and gate on the result")
    sc.add_argument("path", type=Path)
    sc.add_argument("--baseline", type=Path, help="base-branch checkout: switches to the differential PR gate")
    sc.add_argument("--name", default=None)
    sc.add_argument("--criticality", default="medium", choices=["low", "medium", "high", "critical"])
    sc.add_argument("--internet-facing", action="store_true")
    sc.add_argument("--fail-on", default="blocked", choices=["blocked", "warnings", "never"])
    sc.add_argument("--sarif", type=Path)
    sc.add_argument("--json", type=Path)
    sc.add_argument("--markdown", type=Path, help="e.g. $GITHUB_STEP_SUMMARY")
    a = ap.parse_args(argv)
    if a.cmd == "precommit":
        from .precommit import check
        return check(a.path)
    if a.cmd == "install-hook":
        from .precommit import install_hook
        try:
            print(f"Installed {install_hook(a.path, Path(__file__).resolve().parents[1])}")
            return 0
        except (FileExistsError, OSError, Exception) as e:  # noqa: BLE001
            print(f"error: {e}", file=sys.stderr)
            return 2
    if not a.path.is_dir() or (a.baseline and not a.baseline.is_dir()):
        print("error: path must be a directory", file=sys.stderr)
        return 2

    _bootstrap()
    from sqlalchemy import select

    from .database import SessionLocal, init_db
    from .engine import orchestrator
    from .engine.policy import seed_default_policies
    from .models import Finding, ReleaseEvaluation, Repository, ScanJob
    from .sarif import to_sarif
    from .workspace import repo_workspace

    init_db()
    with SessionLocal() as db:
        seed_default_policies(db)
        repo = Repository(name=(a.name or a.path.resolve().name)[:200], source_type="zip",
                          business_criticality=a.criticality, internet_facing=a.internet_facing)
        db.add(repo)
        db.flush()
        ws = repo_workspace(repo.id)
        _copy_source(a.baseline or a.path, ws)
        repo.workspace_path = str(ws)
        base = ScanJob(repository_id=repo.id, trigger="ci", summary={})
        db.add(base)
        db.commit()
        repo_id, base_id = repo.id, base.id
    orchestrator.run_scan(base_id)

    pr_id = None
    if a.baseline:
        with SessionLocal() as db:
            pr = ScanJob(repository_id=repo_id, trigger="pull_request",
                         summary={"pull_request": {"local_path": str(a.path.resolve()), "number": None}})
            db.add(pr)
            db.commit()
            pr_id = pr.id
        orchestrator.run_scan(pr_id)

    with SessionLocal() as db:
        repo = db.get(Repository, repo_id)
        scan = db.get(ScanJob, pr_id or base_id)
        if scan.status == "failed":
            print(f"Commitly: scan failed: {scan.error}", file=sys.stderr)
            return 2
        execs = [{"scanner": e.scanner, "status": e.status, "ms": e.duration_ms} for e in scan.executions]
        findings = db.scalars(select(Finding).where(Finding.repository_id == repo_id, Finding.status == "open")
                              .order_by(Finding.risk_score.desc())).all()
        if pr_id:
            s = scan.summary
            gate = s["pr_gate"]
            failed = gate["result"] != "pass" and a.fail_on != "never"
            result = {"mode": "pull_request", "gate": gate, "introduced": s["introduced"], "fixed": s["fixed"],
                      "introduced_by_severity": s["introduced_by_severity"], "introduced_items": s["introduced_items"],
                      "scanners": execs}
            headline = f"PR gate: {gate['result'].upper()} ({s['introduced']} new, {s['fixed']} fixed)"
            rows = [(x["severity"], x["category"], x["title"], f"{x['file']}:{x['line'] or ''}") for x in s["introduced_items"][:20]]
        else:
            ev = db.scalar(select(ReleaseEvaluation).where(ReleaseEvaluation.repository_id == repo_id)
                           .order_by(ReleaseEvaluation.created_at.desc()).limit(1))
            status = repo.release_status or "ready"
            failed = (a.fail_on == "blocked" and status == "blocked") or (a.fail_on == "warnings" and status in ("blocked", "warnings"))
            result = {"mode": "release", "release_status": status, "readiness_score": ev.readiness_score if ev else None,
                      "security_score": repo.security_score, "reasons": ev.reasons if ev else [],
                      "summary": {k: v for k, v in (scan.summary or {}).items() if k != "artifacts"}, "scanners": execs}
            headline = f"Release: {status.upper()} (readiness {ev.readiness_score if ev else '-'}, {len(findings)} open findings)"
            rows = [(f.severity, f.category, f.title, f"{f.file_path}:{f.line or ''}") for f in findings[:20]]
        result["passed"] = not failed

        print(f"Commitly | {headline}")
        for r in (result.get("reasons") or [{"text": t} for t in result.get("gate", {}).get("reasons", [])]):
            print(f"  - {r.get('text') if isinstance(r, dict) else r}")
        for e in execs:
            print(f"  scanner {e['scanner']:<9} {e['status']:<12} {e['ms'] or 0} ms")
        if a.json:
            a.json.write_text(json.dumps(result, indent=2, default=str))
        if a.sarif:
            a.sarif.write_text(json.dumps(to_sarif(list(findings)), indent=1))
        if a.markdown:
            md = [f"## Commitly security gate: {'✅ passed' if not failed else '❌ failed'}", "", f"**{headline}**", ""]
            reasons = result.get("reasons") or [{"text": t} for t in result.get("gate", {}).get("reasons", [])]
            md += [f"- {r.get('text')}" for r in reasons] + [""]
            if rows:
                md += ["| Severity | Category | Finding | Location |", "|---|---|---|---|"]
                md += [f"| {sv} | {c} | {t.replace('|', '/')[:100]} | `{loc}` |" for sv, c, t, loc in rows]
            with open(a.markdown, "a", encoding="utf-8") as fh:
                fh.write("\n".join(md) + "\n")
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
