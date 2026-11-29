"""Explainable, deterministic risk scoring.

Every point added or removed is recorded as a factor with its kind:
  evidence  – directly observed by a scanner (e.g. secret detected, CVE has a fix)
  context   – declared by the user about the repository (criticality, internet exposure)
  inferred  – SentinelForge's reasoning from the weakness class (e.g. injection is commonly exploitable)
Reachability is never claimed: no call-graph analysis is performed, and the factor says so.
Weights are configurable via SF_RISK_WEIGHTS (JSON object overriding DEFAULT_WEIGHTS keys).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from ..config import get_settings
from ..models import Finding, Repository

DEFAULT_WEIGHTS = {
    "base_critical": 9.0, "base_high": 7.0, "base_medium": 4.5, "base_low": 2.0, "base_info": 0.5,
    "secret_exposure": 1.5, "exploitable_class": 1.0, "internet_facing": 1.0, "public_exposure_rule": 1.0,
    "criticality_critical": 1.0, "criticality_high": 0.5, "criticality_low": -0.5,
    "fix_available": 0.3, "corroborated": 0.3, "age_30d": 0.5, "age_90d": 1.0, "default_severity_penalty": -0.5,
}
EXPLOITABLE_CWES = {"CWE-78": "OS command injection", "CWE-89": "SQL injection", "CWE-94": "code injection",
                    "CWE-95": "eval injection", "CWE-502": "unsafe deserialization", "CWE-22": "path traversal",
                    "CWE-918": "SSRF", "CWE-79": "cross-site scripting", "CWE-611": "XXE"}
PUBLIC_EXPOSURE_RULES = {"CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_260", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55",
                         "CKV_AWS_56", "CKV_AWS_20", "CKV_AWS_57"}
PRIORITY = [(85, "critical", "P1", "Fix before release"), (65, "high", "P2", "Fix this sprint"),
            (40, "medium", "P3", "Schedule fix"), (0, "low", "P4", "Backlog / accept with justification")]
REPO_PENALTY = {"critical": 15, "high": 6, "medium": 2, "low": 0.5}


def weights() -> dict[str, float]:
    w = dict(DEFAULT_WEIGHTS)
    raw = get_settings().risk_weights
    if raw:
        w.update({k: float(v) for k, v in json.loads(raw).items() if k in w})
    return w


def _f(name, delta, kind, detail):
    return {"factor": name, "delta": round(delta, 2), "kind": kind, "detail": detail}


def score_finding(f: Finding, repo: Repository, now: datetime | None = None) -> tuple[float, str, list[dict]]:
    w = weights()
    now = now or datetime.now(timezone.utc)
    evidence = next((x.get("evidence") for x in (f.risk_factors or []) if "evidence" in x), {}) or {}
    factors = [_f("Scanner severity", w[f"base_{f.severity}"], "evidence", f"{', '.join(f.scanners or [])} reported {f.severity}")]
    if "default" in (evidence.get("severity_sources") or []) and len(evidence.get("severity_sources")) == 1:
        factors.append(_f("Severity not provided by scanner", w["default_severity_penalty"], "inferred",
                          "Scanner gave no severity; SentinelForge default applied, so confidence is lower"))
    if f.category == "secret":
        factors.append(_f("Secret exposure", w["secret_exposure"], "evidence",
                          "Credential-like value committed to source; assume it is compromised"))
    hits = [c for c in (f.cwe or []) if c in EXPLOITABLE_CWES]
    if hits:
        factors.append(_f("Commonly exploitable weakness", w["exploitable_class"], "inferred",
                          f"{hits[0]} ({EXPLOITABLE_CWES[hits[0]]}) is frequently exploited when input is attacker-controlled"))
    if f.category == "iac" and f.rule_id in PUBLIC_EXPOSURE_RULES:
        factors.append(_f("Public exposure in infrastructure", w["public_exposure_rule"], "evidence",
                          f"{f.rule_id} indicates a resource reachable from the internet"))
    if repo.internet_facing:
        factors.append(_f("Internet-facing service", w["internet_facing"], "context", "Repository is declared internet-facing"))
    crit_key = f"criticality_{repo.business_criticality}"
    if crit_key in w:
        factors.append(_f("Business criticality", w[crit_key], "context", f"Repository criticality is {repo.business_criticality}"))
    if f.category == "dependency":
        if f.fixed_version:
            factors.append(_f("Fix available", w["fix_available"], "evidence", f"Upgrade to {f.fixed_version} resolves it"))
        factors.append(_f("Reachability not analyzed", 0, "inferred",
                          "No call-graph evidence; the vulnerable code path may or may not be used"))
    if len(f.scanners or []) > 1:
        factors.append(_f("Corroborated by multiple scanners", w["corroborated"], "evidence", " + ".join(f.scanners)))
    first = f.first_seen_at if f.first_seen_at.tzinfo else f.first_seen_at.replace(tzinfo=timezone.utc)
    age = (now - first).days
    if age >= 90:
        factors.append(_f("Open for 90+ days", w["age_90d"], "evidence", f"First seen {age} days ago"))
    elif age >= 30:
        factors.append(_f("Open for 30+ days", w["age_30d"], "evidence", f"First seen {age} days ago"))

    score = max(0.0, min(100.0, round(sum(x["delta"] for x in factors) * 10, 1)))
    category = next(c for t, c, _, _ in PRIORITY if score >= t)
    return score, category, factors


def priority_for(score: float) -> dict:
    t, c, p, action = next(x for x in PRIORITY if score >= x[0])
    return {"priority": p, "category": c, "action": action}


def rescore_repository(db, repo: Repository) -> float:
    """Score every finding; store the repository security score (100 = no open risk).
    Penalty per open finding by risk category: critical 15, high 6, medium 2, low 0.5."""
    from sqlalchemy import select
    penalty = 0.0
    for f in db.scalars(select(Finding).where(Finding.repository_id == repo.id)):
        evidence = next((x for x in (f.risk_factors or []) if "evidence" in x), None)
        score, cat, factors = score_finding(f, repo)
        f.risk_score, f.risk_category = score, cat
        f.risk_factors = ([evidence] if evidence else []) + factors
        if f.status == "open":
            penalty += REPO_PENALTY.get(cat, 0)
    # Diminishing curve so posture stays comparable for large repos: 0 penalty = 100, 50 points = 50, 150 = 25.
    repo.security_score = round(100.0 / (1.0 + penalty / 50.0), 1)
    return repo.security_score
