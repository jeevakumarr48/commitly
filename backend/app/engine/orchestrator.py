"""Scan orchestrator: bounded background execution of independent scanner adapters."""
from __future__ import annotations

import logging
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..events import publish
from ..config import get_settings
from ..database import SessionLocal
from ..models import Dependency, Repository, SBOMComponent, ScanJob, ScannerExecution, ScannerResult, utcnow
from ..scanners import get_adapters
from ..scanners.adapters import TrivyImageAdapter
from ..scanners.base import NormalizedFinding
from ..workspace import WorkspaceError, content_hash, git_clone, repo_workspace
from . import ingest

log = logging.getLogger("commitly.orchestrator")
_executor: ThreadPoolExecutor | None = None


def executor() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=max(1, get_settings().max_concurrent_scans), thread_name_prefix="scan")
    return _executor


def artifacts_dir(scan_id: str) -> Path:
    return (get_settings().data_dir / "artifacts" / scan_id).resolve()


def recover_interrupted(db: Session) -> None:
    """Scans left queued/running by a previous process can never finish; mark them failed.
    With external workers the queue outlives the API, so nothing is touched here (workers recover their own)."""
    if get_settings().worker_mode == "external":
        return
    for s in db.scalars(select(ScanJob).where(ScanJob.status.in_(("queued", "running")))):
        s.status, s.error, s.finished_at = "failed", "Interrupted by server restart", utcnow()
    db.commit()


def enqueue(scan_id: str) -> None:
    if get_settings().worker_mode == "external":
        return  # stays 'queued' in the database until a worker process claims it
    executor().submit(run_scan_safely, scan_id)


def run_scan_safely(scan_id: str) -> None:
    try:
        run_scan(scan_id)
    except Exception:  # never let a worker die silently
        log.exception("Scan %s crashed", scan_id)
        with SessionLocal() as db:
            scan = db.get(ScanJob, scan_id)
            if scan and scan.status not in ("completed", "partial"):
                scan.status, scan.error, scan.finished_at = "failed", "Internal error during scan", utcnow()
                audit.record(db, "scan.failed", "scan", scan.id, repository_id=scan.repository_id)
                db.commit()
                publish("scan.finished", scan.repository_id, scan_id=scan.id, status="failed", error=scan.error)


def run_scan(scan_id: str, force: bool = False) -> None:
    settings = get_settings()
    with SessionLocal() as db:
        scan = db.get(ScanJob, scan_id)
        repo = db.get(Repository, scan.repository_id)
        scan.status, scan.started_at = "running", utcnow()
        audit.record(db, "scan.started", "scan", scan.id, repository_id=repo.id)
        db.commit()
        publish("scan.started", repo.id, scan_id=scan.id, repository=repo.name, trigger=scan.trigger,
                scanners=[a.name for a in get_adapters()])

        image = (scan.summary or {}).get("image")
        if image:
            _run_image_scan(db, repo, scan, image, settings.scan_timeout_seconds * 2)
            return

        # 1. Prepare an isolated workspace
        try:
            src = _prepare_source(db, repo, scan)
        except WorkspaceError as e:
            scan.status, scan.error, scan.finished_at = "failed", str(e), utcnow()
            audit.record(db, "scan.failed", "scan", scan.id, repository_id=repo.id, details={"error": str(e)})
            db.commit()
            _publish_finished(repo, scan)
            return

        # 2. Incremental: skip scanners entirely if the source is byte-identical to the last good scan
        scan.content_hash = content_hash(src)
        prev = db.scalar(select(ScanJob).where(ScanJob.repository_id == repo.id, ScanJob.id != scan.id,
                                               ScanJob.status == "completed", ScanJob.content_hash == scan.content_hash)
                         .order_by(ScanJob.created_at.desc()).limit(1))
        is_pr = bool((scan.summary or {}).get("pull_request"))
        if prev and not is_pr and not force and not (scan.summary or {}).get("force"):
            _finish_cached(db, repo, scan, prev)
            return

        # 3. Run each enabled adapter independently (PRs: only changed files, only relevant scanners)
        out_root = artifacts_dir(scan.id)
        findings: list[NormalizedFinding] = []
        succeeded: set[str] = set()
        components, deps, vuln_counts, artifacts = [], [], {}, {}
        plan = _incremental_plan(repo, scan, src) if is_pr else None
        for adapter in get_adapters():
            target = plan.targets.get(adapter.name, src) if plan else src
            if plan and target is None:
                db.add(ScannerExecution(scan_id=scan.id, scanner=adapter.name, status="skipped", duration_ms=0,
                                        error=f"Incremental: {plan.reasons.get(adapter.name, 'not needed')}"))
                db.commit()
                publish("scanner.finished", repo.id, scan_id=scan.id, scanner=adapter.name, status="skipped",
                        duration_ms=0, findings=0, by_severity={}, preview=[], error=plan.reasons.get(adapter.name))
                continue
            ex = ScannerExecution(scan_id=scan.id, scanner=adapter.name, status="running")
            db.add(ex)
            db.commit()
            publish("scanner.started", repo.id, scan_id=scan.id, scanner=adapter.name)
            outcome = adapter.run(target, out_root / adapter.name, settings.scan_timeout_seconds)
            ex.status, ex.scanner_version, ex.duration_ms, ex.error = outcome.status, outcome.version, outcome.duration_ms, outcome.error
            if outcome.status == "succeeded":
                succeeded.add(adapter.name)
                ex.findings_count = len(outcome.result.findings) if adapter.produces == "findings" else len(outcome.result.components)
                ex.result = ScannerResult(raw_output=outcome.raw, truncated=outcome.truncated)
                findings += outcome.result.findings
                if adapter.produces == "sbom":
                    components += outcome.result.components
                    artifacts.update({k: v for k, v in outcome.result.artifacts.items() if isinstance(v, str)})
                else:
                    deps += [(adapter.name, c) for c in outcome.result.components]
                    vuln_counts.update(outcome.result.artifacts.get("vuln_counts", {}))
            db.commit()
            sev: dict[str, int] = {}
            for f in outcome.result.findings if outcome.status == "succeeded" else []:
                sev[f.severity] = sev.get(f.severity, 0) + 1
            publish("scanner.finished", repo.id, scan_id=scan.id, scanner=adapter.name, status=outcome.status,
                    duration_ms=outcome.duration_ms, findings=sum(sev.values()), by_severity=sev,
                    components=len(outcome.result.components) if outcome.status == "succeeded" and adapter.produces == "sbom" else None,
                    preview=[{"title": f.title[:120], "severity": f.severity, "file": f.file_path, "line": f.line}
                             for f in sorted(outcome.result.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))[:5]]
                    if outcome.status == "succeeded" else [], error=(outcome.error or "")[:200] or None)

        # 3b. License compliance from the dependency inventory (Trivy; Syft when Trivy did not run)
        lic_src = deps or [("syft", c) for c in components if c.type == "library"]
        lic_stats = {"registry_filled": 0, "lookup_enabled": settings.license_lookup}
        if lic_src:
            from . import licenses
            lic_stats["registry_filled"] = licenses.enrich(lic_src, settings.license_lookup)
            lic_findings = licenses.findings_for(lic_src)
            lic_stats["risky"] = len(lic_findings)
            findings += lic_findings
            succeeded.add("license")
        scan.summary = {**(scan.summary or {}), "licenses": lic_stats}

        if is_pr:
            _finish_pull_request(db, repo, scan, src, findings, succeeded, plan)
            return

        # 4. Normalize, correlate, persist
        stats = ingest.persist(db, repo, scan, src, findings, succeeded)
        for name, c in deps:
            db.add(Dependency(repository_id=repo.id, scan_id=scan.id, name=c.name[:300], version=c.version, ecosystem=c.ecosystem,
                              license=", ".join(c.licenses)[:200] or None, manifest_path=c.manifest_path,
                              direct=(c.type == "direct") if c.type else None, source=name,
                              vulnerability_count=vuln_counts.get(f"{c.name}@{c.version}", 0)))
        dep_lic = {(c.name, c.version): c.licenses for _, c in deps if c.licenses}
        for c in components:
            db.add(SBOMComponent(repository_id=repo.id, scan_id=scan.id, name=(c.name or "?")[:300], version=c.version,
                                 purl=c.purl, type=c.type, licenses=c.licenses or dep_lic.get((c.name, c.version)) or None))

        ran = [e for e in scan.executions if e.status != "unavailable"]
        scan.status = "failed" if not succeeded else ("completed" if all(e.status == "succeeded" for e in ran) else "partial")
        scan.summary = {**stats, "scanners_succeeded": sorted(succeeded), "artifacts": artifacts, "licenses": lic_stats,
                        "dependencies": len(deps), "sbom_components": len(components)}
        scan.finished_at = repo.last_scan_at = utcnow()
        _post_process(db, repo, scan)
        audit.record(db, f"scan.{scan.status}", "scan", scan.id, repository_id=repo.id,
                     details={k: v for k, v in scan.summary.items() if k != "artifacts"})
        db.commit()
        _publish_finished(repo, scan)


def _run_image_scan(db: Session, repo: Repository, scan: ScanJob, image: str, timeout: int) -> None:
    adapter = TrivyImageAdapter(get_settings().scanner_paths().get("trivy"), image=image)
    ex = ScannerExecution(scan_id=scan.id, scanner=adapter.name, status="running")
    db.add(ex)
    db.commit()
    out = adapter.run(Path("."), artifacts_dir(scan.id) / "trivy-image", timeout)
    ex.status, ex.scanner_version, ex.duration_ms, ex.error = out.status, out.version, out.duration_ms, out.error
    stats = {}
    if out.status == "succeeded":
        ex.findings_count = len(out.result.findings)
        ex.result = ScannerResult(raw_output=out.raw, truncated=out.truncated)
        for nf in out.result.findings:
            nf.file_path = f"image:{image}"  # findings are keyed to the image, not to source files
        stats = ingest.persist(db, repo, scan, Path("."), out.result.findings, {adapter.name})
    scan.status = "completed" if out.status == "succeeded" else "failed"
    scan.error = None if out.status == "succeeded" else out.error
    scan.summary = {**stats, "image": image, "scanners_succeeded": [adapter.name] if out.status == "succeeded" else []}
    scan.finished_at = utcnow()
    _post_process(db, repo, scan)
    audit.record(db, f"scan.{scan.status}", "scan", scan.id, repository_id=repo.id, details={"image": image, **stats})
    db.commit()
    _publish_finished(repo, scan)


def _prepare_source(db: Session, repo: Repository, scan: ScanJob) -> Path:
    pr = (scan.summary or {}).get("pull_request")
    if pr and pr.get("local_path"):  # set only by the CI command line (app.cli), never by the HTTP API
        return Path(pr["local_path"])
    if pr:  # PR heads go to their own workspace so the default-branch copy stays intact
        dest = repo_workspace(f"{repo.id}pr")
        scan.commit_sha = git_clone(pr["clone_url"], pr["head_ref"], dest)
        shutil.rmtree(dest / ".git", ignore_errors=True)
        return dest
    if repo.source_type == "zip":
        src = Path(repo.workspace_path or "")
        if not src.is_dir():
            raise WorkspaceError("Uploaded source is missing. Upload the archive again.")
        return src
    dest = repo_workspace(repo.id)
    scan.commit_sha = git_clone(repo.url, repo.default_branch, dest)
    shutil.rmtree(dest / ".git", ignore_errors=True)
    repo.workspace_path = str(dest)
    return dest


def _finish_cached(db: Session, repo: Repository, scan: ScanJob, prev: ScanJob) -> None:
    for e in prev.executions:
        db.add(ScannerExecution(scan_id=scan.id, scanner=e.scanner, scanner_version=e.scanner_version,
                                status="skipped" if e.status == "succeeded" else e.status, findings_count=e.findings_count,
                                duration_ms=0, error="Source unchanged since previous scan; results reused"
                                if e.status == "succeeded" else e.error))
    scan.status = "completed"
    scan.summary = {**(prev.summary or {}), "cached_from_scan": prev.id, "new": 0, "reopened": 0, "auto_resolved": 0}
    scan.finished_at = repo.last_scan_at = utcnow()
    _post_process(db, repo, scan)
    audit.record(db, "scan.completed", "scan", scan.id, repository_id=repo.id, details={"cached_from_scan": prev.id})
    db.commit()
    _publish_finished(repo, scan)


def _incremental_plan(repo: Repository, scan: ScanJob, head: Path):
    """Changed-files plan for a PR scan, or None for a full scan (no baseline, disabled, or forced)."""
    from .incremental import build_plan
    base = Path(repo.workspace_path or "")
    if not get_settings().incremental_pr_scans or (scan.summary or {}).get("force") or not base.is_dir() \
            or base.resolve() == head.resolve():
        return None
    return build_plan(base, head, repo_workspace(f"{repo.id}delta"), [a.name for a in get_adapters()])


def _finish_pull_request(db: Session, repo: Repository, scan: ScanJob, src: Path, findings: list[NormalizedFinding],
                        succeeded: set[str], plan=None) -> None:
    """PR scans are differential and read-only with respect to the repository's findings."""
    diff = ingest.diff_against_baseline(db, repo, src, findings, succeeded, plan)
    diff["scope"] = plan.summary() if plan else {"mode": "full"}
    gate = ingest.pr_gate(diff, get_settings().pr_max_new_high)
    ran = [e for e in scan.executions if e.status not in ("unavailable", "skipped")]
    nothing_to_scan = plan is not None and not ran
    scan.status = "completed" if nothing_to_scan else "failed" if not succeeded else (
        "completed" if all(e.status == "succeeded" for e in ran) else "partial")
    if not succeeded and not nothing_to_scan:
        gate = {"result": "error", "reasons": ["No scanner succeeded"]}
    scan.summary = {**(scan.summary or {}), **diff, "pr_gate": gate, "scanners_succeeded": sorted(succeeded)}
    scan.finished_at = utcnow()
    audit.record(db, "pull_request.evaluated", "scan", scan.id, repository_id=repo.id,
                 details={"pull_request": scan.summary["pull_request"].get("number"), "gate": gate["result"],
                          "introduced": diff["introduced"], "fixed": diff["fixed"]})
    db.commit()
    from ..integrations import github_status
    github_status.report(repo, scan)
    from ..integrations import alerts
    alerts.dispatch(alerts.pr_event(repo, scan))
    _publish_finished(repo, scan)


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _publish_finished(repo: Repository, scan: ScanJob) -> None:
    s = scan.summary or {}
    publish("scan.finished", repo.id, scan_id=scan.id, repository=repo.name, status=scan.status, error=scan.error,
            release_status=repo.release_status, security_score=repo.security_score,
            unique_findings=s.get("unique_findings"), new=s.get("new"), auto_resolved=s.get("auto_resolved"),
            cached=bool(s.get("cached_from_scan")), trigger=scan.trigger, pull_request=s.get("pull_request"),
            pr_gate=s.get("pr_gate"), introduced=s.get("introduced"), fixed=s.get("fixed"))


def _post_process(db: Session, repo: Repository, scan: ScanJob) -> None:
    """Hook for risk scoring and release evaluation (Phase 3 / Phase 5)."""
    try:
        from . import post_scan  # optional until those phases land
    except ImportError:
        return
    post_scan.run(db, repo, scan)
    # Snapshot posture on the scan so trends can be charted later without recomputing history.
    db.flush()
    from sqlalchemy import func
    from ..models import Finding
    open_by_sev = dict(db.execute(select(Finding.severity, func.count()).where(Finding.repository_id == repo.id,
                                                                              Finding.status == "open")
                                  .group_by(Finding.severity)).all())
    scan.summary = {**(scan.summary or {}), "posture": {"security_score": repo.security_score, "release_status": repo.release_status,
                                                        "open_by_severity": open_by_sev, "open_total": sum(open_by_sev.values())}}
