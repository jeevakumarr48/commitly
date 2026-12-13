"""Normalization → fingerprinting → cross-scanner correlation → persistence.

Fingerprints are designed so the *same issue* collapses across scanners and rescans,
while unrelated issues stay separate:
  secret      file + normalized code line            (Gitleaks and Semgrep on the same line merge)
  sast        primary CWE (or rule) + file + code line
  dependency  CVE + package + installed version + manifest
  iac         rule + file + resource
Line *content* is hashed instead of line numbers, so findings survive unrelated edits that shift lines.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..models import Finding, Repository, ScanJob, Vulnerability, new_id, utcnow
from ..redaction import redact
from ..scanners.base import SEVERITIES, NormalizedFinding

SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 … critical=4
# When scanners disagree on wording, prefer the more specialized source for that category.
PREFERRED = {"secret": ["gitleaks", "semgrep"], "dependency": ["trivy"], "iac": ["checkov"], "sast": ["semgrep"]}
_STR_LIT = re.compile(r"""(["'])(?:(?=(\\?))\2.)*?\1""")


def _line_text(src: Path, file_path: str | None, line: int | None) -> str | None:
    if not file_path or not line:
        return None
    p = (src / file_path).resolve()
    if not p.is_relative_to(src.resolve()) or not p.is_file() or p.stat().st_size > 2_000_000:
        return None
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            for i, text in enumerate(f, 1):
                if i == line:
                    return text
    except OSError:
        return None
    return None


def _snippet(src: Path, f: NormalizedFinding) -> str | None:
    if not f.file_path or not f.line:
        return None
    p = (src / f.file_path).resolve()
    if not p.is_relative_to(src.resolve()) or not p.is_file() or p.stat().st_size > 2_000_000:
        return None
    start, end = max(1, f.line - 2), min((f.end_line or f.line) + 2, f.line + 12)
    out = []
    with open(p, encoding="utf-8", errors="replace") as fh:
        for i, text in enumerate(fh, 1):
            if i > end:
                break
            if i >= start:
                text = text.rstrip("\n")[:300]
                if f.category == "secret" and f.line <= i <= (f.end_line or f.line):
                    text = _STR_LIT.sub('"[REDACTED]"', text)  # never persist the secret itself
                out.append(f"{i:>5} | {redact(text)}")
    return "\n".join(out) or None


def fingerprint(repo_id: str, f: NormalizedFinding, line_text: str | None) -> str:
    code = re.sub(r"\s+", "", line_text) if line_text else f"L{f.line}"
    code_h = hashlib.sha256(code.encode()).hexdigest()[:16]
    if f.category == "dependency":
        key = f"dep|{f.cve or f.rule_id}|{f.package_name}|{f.package_version}|{f.file_path}"
    elif f.category == "license":  # version bumps keep the same finding; a license change is a new one
        key = f"lic|{f.rule_id}|{f.package_name}|{f.file_path}"
    elif f.category == "secret":
        key = f"secret|{f.file_path}|{code_h}"
    elif f.category == "iac":
        key = f"iac|{f.rule_id}|{f.file_path}|{f.extra.get('resource')}"
    else:
        key = f"{f.category}|{(f.cwe[0] if f.cwe else f.rule_id)}|{f.file_path}|{code_h}"
    return hashlib.sha256(f"{repo_id}|{key}".encode()).hexdigest()


@dataclass
class Group:
    fp: str
    members: list[NormalizedFinding] = field(default_factory=list)

    def primary(self) -> NormalizedFinding:
        order = PREFERRED.get(self.members[0].category, [])
        return sorted(self.members, key=lambda m: (order.index(m.scanner) if m.scanner in order else 99,
                                                   -SEV_RANK[m.severity]))[0]

    def severity(self) -> str:
        return max((m.severity for m in self.members), key=lambda s: SEV_RANK[s])


def correlate(repo_id: str, src: Path, findings: list[NormalizedFinding]) -> dict[str, Group]:
    groups: dict[str, Group] = {}
    for f in findings:
        fp = fingerprint(repo_id, f, _line_text(src, f.file_path, f.line))
        groups.setdefault(fp, Group(fp)).members.append(f)
    return groups


def persist(db: Session, repo: Repository, scan: ScanJob, src: Path, findings: list[NormalizedFinding],
            succeeded_scanners: set[str]) -> dict:
    groups = correlate(repo.id, src, findings)
    vulns = _upsert_vulns(db, findings)
    existing = {f.fingerprint: f for f in db.scalars(select(Finding).where(Finding.repository_id == repo.id))}
    now = utcnow()
    created, reopened, seen = [], [], set()

    for fp, g in groups.items():
        p = g.primary()
        scanners = sorted({m.scanner for m in g.members})
        cwe = sorted({c for m in g.members for c in m.cwe})
        evidence = {"scanners": scanners, "rule_ids": sorted({m.rule_id for m in g.members}),
                    "severity_sources": sorted({m.severity_source for m in g.members}),
                    "references": sorted({r for m in g.members for r in m.references})[:8],
                    **{k: v for k, v in p.extra.items() if v is not None}}
        row = existing.get(fp)
        if row is None:
            row = Finding(repository_id=repo.id, fingerprint=fp, first_scan_id=scan.id, first_seen_at=now, is_demo=repo.is_demo)
            db.add(row)
            created.append(row)
        elif row.status == "resolved":
            row.status, row.resolved_at = "open", None
            reopened.append(row)
        row.last_scan_id, row.last_seen_at = scan.id, now
        row.scanners, row.rule_id, row.category = scanners, p.rule_id, p.category
        row.severity, row.title, row.description = g.severity(), p.title[:500], p.description
        row.file_path, row.line, row.end_line = p.file_path, p.line, p.end_line
        row.snippet = _snippet(src, p)
        row.cwe, row.cve = cwe or None, p.cve
        row.package_name, row.package_version, row.fixed_version = p.package_name, p.package_version, p.fixed_version
        row.occurrences = len(g.members)
        row.risk_factors = [{"evidence": evidence}]  # replaced by the risk engine
        if p.cve:
            row.vulnerability = vulns[p.cve]
        seen.add(fp)

    # Auto-resolve: open findings no longer reported, but only if every scanner that reported them ran successfully now.
    resolved = []
    for fp, row in existing.items():
        if fp in seen or row.status != "open":
            continue
        if set(row.scanners or []) and set(row.scanners) <= succeeded_scanners:
            row.status, row.resolved_at = "resolved", now
            resolved.append(row)

    db.flush()
    for action, rows in (("finding.created", created), ("finding.reopened", reopened), ("finding.auto_resolved", resolved)):
        if rows:
            audit.record(db, action, "scan", scan.id, repository_id=repo.id,
                         details={"count": len(rows), "finding_ids": [r.id for r in rows[:100]]})
    return {"raw_findings": len(findings), "unique_findings": len(groups), "duplicates_merged": len(findings) - len(groups),
            "new": len(created), "reopened": len(reopened), "auto_resolved": len(resolved)}


def _upsert_vulns(db: Session, findings: list[NormalizedFinding]) -> dict[str, Vulnerability]:
    """Vulnerabilities are shared across repositories, so parallel scans can meet the same CVE.
    INSERT .. ON CONFLICT DO NOTHING makes that race safe on SQLite and PostgreSQL alike."""
    cves = {f.cve: f for f in findings if f.cve}
    if not cves:
        return {}
    dialect = db.get_bind().dialect.name
    if dialect in ("sqlite", "postgresql"):
        mod = __import__(f"sqlalchemy.dialects.{dialect}", fromlist=["insert"])
        db.execute(mod.insert(Vulnerability).values([{"id": new_id(), "identifier": c} for c in cves])
                   .on_conflict_do_nothing(index_elements=["identifier"]))
    rows = {v.identifier: v for v in db.scalars(select(Vulnerability).where(Vulnerability.identifier.in_(list(cves))))}
    for c, f in cves.items():
        v = rows.get(c)
        if v is None:  # other databases: plain insert
            v = rows[c] = Vulnerability(identifier=c)
            db.add(v)
        v.title, v.severity = f.title[:500], f.severity
        v.cvss_score, v.references = f.extra.get("cvss"), f.references or None
    return rows

def diff_against_baseline(db: Session, repo: Repository, src: Path, findings: list[NormalizedFinding],
                          succeeded_scanners: set[str], plan=None) -> dict:
    """Differential scan for a pull request: compare the PR head with the repository's current findings
    WITHOUT changing them. 'Introduced' = present in the PR but not already tracked as open/accepted on the
    default branch. Nothing is written, so a PR can never resolve or reopen findings on the main line."""
    groups = correlate(repo.id, src, findings)
    existing = {f.fingerprint: f for f in db.scalars(select(Finding).where(Finding.repository_id == repo.id))}
    introduced = []
    for fp, g in groups.items():
        row = existing.get(fp)
        if row is None or row.status == "resolved":
            p = g.primary()
            introduced.append({"title": p.title[:200], "severity": g.severity(), "category": p.category, "rule_id": p.rule_id,
                               "file": p.file_path, "line": p.line, "scanners": sorted({m.scanner for m in g.members})})
    deleted = set(plan.deleted) if plan else set()

    def could_fix(r) -> bool:
        if r.file_path in deleted:
            return True  # the file is gone, so the finding is gone
        if not (set(r.scanners or []) and set(r.scanners) <= succeeded_scanners):
            return False
        return plan is None or plan.in_scope(r.file_path, r.category)
    fixed = [r for fp, r in existing.items() if fp not in groups and r.status == "open" and could_fix(r)]
    introduced.sort(key=lambda x: -SEV_RANK[x["severity"]])
    by_sev: dict[str, int] = {}
    for x in introduced:
        by_sev[x["severity"]] = by_sev.get(x["severity"], 0) + 1
    return {"raw_findings": len(findings), "unique_findings": len(groups), "introduced": len(introduced),
            "introduced_by_severity": by_sev, "introduced_items": introduced[:50], "fixed": len(fixed),
            "baseline_open": sum(r.status == "open" for r in existing.values())}


def pr_gate(diff: dict, max_new_high: int = 0) -> dict:
    """Deterministic pull-request gate: block new criticals and new secrets; cap new highs."""
    items, reasons = diff["introduced_items"], []
    crit = sum(1 for x in items if x["severity"] == "critical")
    secrets = sum(1 for x in items if x["category"] == "secret")
    high = sum(1 for x in items if x["severity"] == "high")
    if crit:
        reasons.append(f"{crit} new critical finding(s)")
    if secrets:
        reasons.append(f"{secrets} new exposed secret(s)")
    lic = sum(1 for x in items if x["category"] == "license" and x["severity"] in ("critical", "high"))
    if lic:
        reasons.append(f"{lic} new dependency with a network-copyleft, source-available or proprietary license")
    if high > max_new_high:
        reasons.append(f"{high} new high finding(s); limit {max_new_high}")
    return {"result": "fail" if reasons else "pass", "reasons": reasons or ["No new critical, high or secret findings"]}
