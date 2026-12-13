"""Deterministic policy engine and release readiness.

AI output is never an input here. Decisions depend only on stored findings, scans, SBOM data and policy config,
so the same state always yields the same decision.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..models import (Dependency, Finding, Policy, PolicyDecision, ReleaseEvaluation, Repository, SBOMComponent,
                      ScanJob)

SEV = ["info", "low", "medium", "high", "critical"]

RULE_TYPES = {
    "max_findings": "Fail when open findings of the given severities exceed max_count",
    "max_risk": "Fail when open findings at or above min_risk_score exceed max_count",
    "no_secrets": "Fail when any exposed secret is open",
    "require_sbom": "Fail when the latest scan produced no SBOM",
    "require_scan_complete": "Fail when the latest source scan did not complete with all scanners",
    "required_scanners": "Fail when listed scanners did not succeed in the latest source scan",
    "prohibited_licenses": "Fail when a dependency uses a listed SPDX license (only when license evidence exists)",
    "license_categories": "Fail when an open license finding falls into a listed category (e.g. network-copyleft)",
}

DEFAULT_POLICIES = [
    dict(key="block-critical", name="Block critical vulnerabilities", rule_type="max_findings", action="block",
         params={"severities": ["critical"], "max_count": 0}, description="Releases may not contain open critical findings."),
    dict(key="no-exposed-secrets", name="Reject exposed secrets", rule_type="no_secrets", action="block", params={},
         description="Any committed credential blocks release until rotated and removed."),
    dict(key="approve-high-risk", name="Require approval for high-risk findings", rule_type="max_risk", action="require_approval",
         params={"min_risk_score": 65, "max_count": 0},
         description="Open findings scored 65+ need a security owner to accept the risk or fix them."),
    dict(key="scan-complete", name="Require completed security scan", rule_type="require_scan_complete", action="block", params={},
         description="The latest scan must have completed without scanner failures."),
    dict(key="require-sbom", name="Require SBOM", rule_type="require_sbom", action="warn", params={},
         description="An SBOM should exist for every release (needs Syft)."),
    dict(key="prohibited-licenses", name="Block prohibited licenses", rule_type="prohibited_licenses", action="block",
         params={"licenses": ["AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"]},
         description="Copyleft licenses incompatible with distribution. Evaluated only when license data exists."),
    *(LICENSE_DEFAULTS := [
        dict(key="license-block-network-copyleft", name="Block network-copyleft and non-open licenses", rule_type="license_categories",
             action="block", params={"categories": ["network-copyleft", "source-available", "proprietary"]},
             description="AGPL/SSPL force source release for SaaS; source-available and proprietary packages restrict use."),
        dict(key="license-review-copyleft", name="Review strong-copyleft licenses", rule_type="license_categories",
             action="require_approval", params={"categories": ["strong-copyleft"]},
             description="GPL-family dependencies need a legal/security owner to confirm how the software is distributed."),
    ]),
]


def seed_default_policies(db: Session) -> None:
    if db.scalar(select(Policy.id).limit(1)):
        _add_license_defaults(db)
        return
    for p in DEFAULT_POLICIES:
        db.add(Policy(**p))
    audit.record(db, "policy.defaults_seeded", "policy", details={"count": len(DEFAULT_POLICIES)})
    db.commit()


def _add_license_defaults(db: Session) -> None:
    """Existing installs get the license policies once; a later delete by the user is respected."""
    from ..models import AuditLog
    if db.scalar(select(AuditLog.id).where(AuditLog.action == "policy.license_defaults_added").limit(1)):
        return
    have = set(db.scalars(select(Policy.key)))
    added = [p for p in LICENSE_DEFAULTS if p["key"] not in have]
    for p in added:
        db.add(Policy(**p))
    audit.record(db, "policy.license_defaults_added", "policy", details={"keys": [p["key"] for p in added]})
    db.commit()


@dataclass
class Decision:
    result: str  # pass | fail | not_applicable
    reason: str
    evidence: dict = field(default_factory=dict)
    finding_ids: list[str] = field(default_factory=list)


def _open(db, repo_id):
    return db.scalars(select(Finding).where(Finding.repository_id == repo_id, Finding.status == "open")).all()


def _latest_source_scan(db, repo_id) -> ScanJob | None:
    return db.scalar(select(ScanJob).where(ScanJob.repository_id == repo_id, ScanJob.trigger.not_in(("container", "pull_request")),
                                           ScanJob.status.not_in(("queued", "running")))
                     .order_by(ScanJob.created_at.desc()).limit(1))


def _data_scan_id(scan: ScanJob | None) -> str | None:
    """A cached (unchanged-source) scan reuses the data stored on the scan it was cached from."""
    if not scan:
        return None
    return (scan.summary or {}).get("cached_from_scan") or scan.id


def evaluate_policy(db: Session, repo: Repository, rule_type: str, params: dict) -> Decision:
    findings = _open(db, repo.id)
    if rule_type == "max_findings":
        sevs = set(params.get("severities") or ["critical"])
        cats = set(params.get("categories") or [])
        hit = [f for f in findings if f.severity in sevs and (not cats or f.category in cats)]
        limit = int(params.get("max_count", 0))
        return Decision("fail" if len(hit) > limit else "pass",
                        f"{len(hit)} open {'/'.join(sorted(sevs))} finding(s); limit {limit}",
                        {"count": len(hit), "limit": limit, "severities": sorted(sevs)}, [f.id for f in hit][:200])
    if rule_type == "max_risk":
        thr, limit = float(params.get("min_risk_score", 65)), int(params.get("max_count", 0))
        hit = [f for f in findings if (f.risk_score or 0) >= thr]
        return Decision("fail" if len(hit) > limit else "pass", f"{len(hit)} open finding(s) with risk ≥ {thr:g}; limit {limit}",
                        {"count": len(hit), "limit": limit, "threshold": thr}, [f.id for f in hit][:200])
    if rule_type == "no_secrets":
        hit = [f for f in findings if f.category == "secret"]
        return Decision("fail" if hit else "pass", f"{len(hit)} exposed secret(s) open" if hit else "No open secrets",
                        {"count": len(hit), "files": sorted({f.file_path for f in hit})[:20]}, [f.id for f in hit])
    if rule_type == "license_categories":
        cats = set(params.get("categories") or [])
        hit = [f for f in findings if f.category == "license" and f.rule_id.removeprefix("license/") in cats]
        return Decision("fail" if hit else "pass",
                        f"{len(hit)} package(s) with {'/'.join(sorted(cats))} license" if hit else f"No open {'/'.join(sorted(cats))} licenses",
                        {"count": len(hit), "categories": sorted(cats),
                         "packages": sorted({f"{f.package_name}@{f.package_version} ({f.file_path})" for f in hit})[:50]},
                        [f.id for f in hit][:200])
    scan = _latest_source_scan(db, repo.id)
    if rule_type == "require_scan_complete":
        if not scan:
            return Decision("fail", "Repository has never been scanned", {})
        failed = [e.scanner for e in scan.executions if e.status in ("failed", "timeout")]
        ok = scan.status == "completed" and not failed
        return Decision("pass" if ok else "fail",
                        f"Latest scan {scan.status}" + (f"; failed: {', '.join(failed)}" if failed else ""),
                        {"scan_id": scan.id, "status": scan.status, "failed_scanners": failed,
                         "unavailable": [e.scanner for e in scan.executions if e.status == "unavailable"]})
    if rule_type == "required_scanners":
        need = set(params.get("scanners") or [])
        got = set((scan.summary or {}).get("scanners_succeeded", [])) if scan else set()
        missing = sorted(need - got)
        return Decision("fail" if missing else "pass", f"Missing: {', '.join(missing)}" if missing else "All required scanners ran",
                        {"required": sorted(need), "succeeded": sorted(got), "scan_id": scan.id if scan else None})
    if rule_type == "require_sbom":
        has = bool(scan and db.scalar(select(SBOMComponent.id).where(SBOMComponent.scan_id == _data_scan_id(scan)).limit(1)))
        return Decision("pass" if has else "fail", "SBOM generated by latest scan" if has else "No SBOM for latest scan (is Syft installed?)",
                        {"scan_id": scan.id if scan else None})
    if rule_type == "prohibited_licenses":
        banned = {x.lower() for x in params.get("licenses", [])}
        lic_rows = [(d.name, d.version, d.license) for d in db.scalars(select(Dependency).where(Dependency.repository_id == repo.id,
                    Dependency.scan_id == _data_scan_id(scan)))]
        lic_rows += [(c.name, c.version, ", ".join(c.licenses or [])) for c in db.scalars(select(SBOMComponent).where(
            SBOMComponent.repository_id == repo.id, SBOMComponent.scan_id == _data_scan_id(scan)))]
        with_evidence = [r for r in lic_rows if r[2]]
        if not with_evidence:
            return Decision("not_applicable", "No license evidence available from scanners", {"packages_checked": len(lic_rows)})
        from .licenses import classify  # exact SPDX match after normalization: "GPL-3.0" never matches "LGPL-3.0"
        banned = {(classify(b).ids or [b])[0].lower() for b in banned}
        hit = sorted({f"{n}@{v} ({l})" for n, v, l in with_evidence if {i.lower() for i in classify(l).ids} & banned})
        return Decision("fail" if hit else "pass", f"{len(hit)} package(s) with prohibited license" if hit else "No prohibited licenses found",
                        {"violations": hit[:50], "packages_with_license_data": len(with_evidence)})
    return Decision("not_applicable", f"Unknown rule type {rule_type}")


def evaluate_release(db: Session, repo: Repository, scan: ScanJob | None, actor: str, simulate: bool = False,
                     policies: list[Policy] | None = None) -> ReleaseEvaluation:
    policies = policies if policies is not None else db.scalars(select(Policy).where(Policy.enabled.is_(True)).order_by(Policy.key)).all()
    ev = ReleaseEvaluation(repository_id=repo.id, scan_id=scan.id if scan else None, status="ready", readiness_score=100,
                           reasons=[], is_simulation=simulate)
    db.add(ev)
    db.flush()
    blocks, warns, approvals = [], [], []
    for p in policies:
        d = evaluate_policy(db, repo, p.rule_type, p.params or {})
        result = d.result
        if result == "fail" and p.action == "warn":
            result = "warn"
        db.add(PolicyDecision(evaluation_id=ev.id, policy_id=p.id, policy_key=p.key, policy_version=p.version, repository_id=repo.id,
                              result=result, reason=d.reason, evidence=d.evidence, finding_ids=d.finding_ids))
        if d.result == "fail":
            {"block": blocks, "warn": warns, "require_approval": approvals}[p.action].append(f"{p.name}: {d.reason}")

    # Cosmetic component (findings) can only lower the score; policy outcome caps it and decides the status.
    open_f = _open(db, repo.id)
    penalty = min(40, sum({"critical": 10, "high": 3, "medium": 0.5}.get(f.severity, 0) for f in open_f))
    score = 100 - penalty - 10 * len(warns) - 15 * len(approvals)
    if blocks:
        status, score = "blocked", min(score - 40 * len(blocks), 39)
    elif warns or approvals:
        status, score = "warnings", min(score, 79)
    else:
        status = "ready"
    ev.status, ev.readiness_score = status, round(max(0, score), 1)
    ev.reasons = [{"type": "blocking", "text": t} for t in blocks] + [{"type": "approval_required", "text": t} for t in approvals] + \
                 [{"type": "warning", "text": t} for t in warns]
    if not simulate:
        repo.release_status = status
    audit.record(db, "release.simulated" if simulate else "release.evaluated", "release_evaluation", ev.id, repository_id=repo.id,
                 actor=actor, details={"status": status, "score": ev.readiness_score, "blocking": len(blocks),
                                       "approvals": len(approvals), "warnings": len(warns)})
    return ev
