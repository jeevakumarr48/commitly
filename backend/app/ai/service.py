"""Provider selection, caching, persistence and audit for AI analysis and remediation."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..models import AIAnalysis, Finding, Policy, Repository, SuggestedPatch
from . import claude_provider, rule_based
from .context import build_context, cache_key
from .schemas import AnalysisOutput, RemediationOutput

log = logging.getLogger("sentinelforge.ai")


def provider_status() -> dict:
    s = get_settings()
    return {"active": "claude" if claude_provider.available() else "rule_based",
            "claude_configured": bool(s.anthropic_api_key), "claude_model": s.anthropic_model if s.anthropic_api_key else None,
            "local_model": "not implemented (planned)", "fallback": "rule_based"}


def _policies(db: Session) -> list[str]:
    return [f"{p.name} ({p.action})" for p in db.scalars(select(Policy).where(Policy.enabled.is_(True)))][:10]


def analyze(db: Session, f: Finding, actor: str, provider: str = "auto") -> AIAnalysis:
    repo = db.get(Repository, f.repository_id)
    ctx = build_context(f, repo, _policies(db))
    use_claude = provider in ("auto", "claude") and claude_provider.available()
    name, model = ("claude", get_settings().anthropic_model) if use_claude else ("rule_based", None)
    key = cache_key(name, model, "analysis", ctx)
    cached = db.scalar(select(AIAnalysis).where(AIAnalysis.cache_key == key, AIAnalysis.finding_id == f.id))
    if cached:
        return cached
    out, chars, note = None, 0, None
    if use_claude:
        try:
            out, chars = claude_provider.run("analysis", ctx, AnalysisOutput)
        except claude_provider.ProviderError as e:
            note = f"Claude unavailable ({e}); used rule-based fallback"
            name, model = "rule_based", None
    if out is None:
        out = rule_based.analyze(f, repo)
    data = out.model_dump()
    if note:
        data["limitations"] = [note, *data["limitations"]][:6]
    row = AIAnalysis(finding_id=f.id, provider=name, model=model, cache_key=key, output=data,
                     confidence=out.confidence, input_chars=chars)
    db.add(row)
    db.flush()
    audit.record(db, "ai.analysis_generated", "finding", f.id, repository_id=f.repository_id, actor=actor,
                 details={"provider": name, "model": model, "analysis_id": row.id, "confidence": out.confidence})
    db.commit()
    return row


def _source_line(f: Finding, repo: Repository) -> str | None:
    """Exact current line for mechanical patches. Never used for secrets."""
    if f.category == "secret" or not repo.workspace_path or not f.file_path:
        return None
    root = Path(repo.workspace_path).resolve()
    p = (root / f.file_path).resolve()
    if not p.is_relative_to(root) or not p.is_file():
        return None
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    if f.category == "dependency" and f.package_name:
        for i, line in enumerate(lines, 1):
            if line.lower().startswith(f.package_name.lower()) and (f.package_version or "") in line:
                f.line = f.line or i
                return line
        return None
    return lines[f.line - 1] if f.line and f.line <= len(lines) else None


def remediate(db: Session, f: Finding, actor: str, provider: str = "auto") -> SuggestedPatch:
    repo = db.get(Repository, f.repository_id)
    line = _source_line(f, repo)
    out, diff = rule_based.remediate(f, repo, line)
    name = "rule_based"
    if not diff and provider in ("auto", "claude") and claude_provider.available():
        try:  # model suggestion only when no exact mechanical fix exists
            ai_out, _ = claude_provider.run("remediation", build_context(f, repo, _policies(db)), RemediationOutput)
            out, name = ai_out, "claude"
            out.confidence = min(out.confidence, 0.7)  # unvalidated model patch: capped until checks pass
        except claude_provider.ProviderError as e:
            log.info("Claude remediation fallback: %s", e)
    factors = {"evidence_quality": "snippet captured" if f.snippet else "no snippet",
               "rule_specificity": f.rule_id, "patch_completeness": "exact line diff" if diff else "illustrative example only",
               "static_validation": "pending", "tests": "not run (SentinelForge never executes repository code)"}
    patch = SuggestedPatch(finding_id=f.id, provider=name, summary=out.summary, explanation=out.explanation, diff=diff,
                           before_code=out.before_code, after_code=out.after_code, side_effects=out.side_effects,
                           validation_requirements=out.validation_requirements, confidence=out.confidence,
                           confidence_factors=factors)
    db.add(patch)
    db.flush()
    from .validation import validate_patch
    validate_patch(db, patch, f, repo)
    audit.record(db, "remediation.suggested", "finding", f.id, repository_id=f.repository_id, actor=actor,
                 details={"patch_id": patch.id, "provider": name, "has_diff": bool(diff), "confidence": patch.confidence})
    db.commit()
    return patch
