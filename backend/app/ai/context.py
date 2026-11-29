"""Builds the *minimum* context an analyst needs. Never sends whole repositories.
Everything from the repository is untrusted and is labeled as such for model providers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..config import get_settings
from ..models import Finding, Repository
from ..redaction import redact
from ..workspace import SKIP_DIRS

MANIFESTS = {"requirements.txt", "pyproject.toml", "package.json", "package-lock.json", "go.mod", "pom.xml",
             "build.gradle", "Gemfile", "Cargo.toml", "Dockerfile", "composer.json"}
PROMPT_VERSION = "v1"


def _structure(root: Path, limit: int = 40) -> tuple[list[str], list[str]]:
    files, manifests = [], []
    if not root.is_dir():
        return files, manifests
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts) or not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if p.name in MANIFESTS:
            manifests.append(rel)
        if len(files) < limit:
            files.append(rel)
    return files, manifests


def build_context(f: Finding, repo: Repository, policies: list[str] | None = None) -> dict:
    files, manifests = _structure(Path(repo.workspace_path or ""))
    ctx = {
        "finding": {
            "title": f.title, "category": f.category, "severity": f.severity, "rule_id": f.rule_id,
            "scanners": f.scanners, "cwe": f.cwe, "cve": f.cve, "file_path": f.file_path, "line": f.line,
            "package": f.package_name, "installed_version": f.package_version, "fixed_version": f.fixed_version,
            "scanner_description": redact((f.description or "")[:1200]),
            "risk_score": f.risk_score, "risk_category": f.risk_category,
        },
        "code_snippet": redact(f.snippet or "")[:2000] or None,  # snippets are already secret-masked at ingest
        "repository": {"criticality": repo.business_criticality, "internet_facing": repo.internet_facing,
                       "manifests": manifests[:15], "sample_files": files[:25]},
        "policies": policies or [],
    }
    raw = json.dumps(ctx, default=str)
    cap = get_settings().ai_max_context_chars
    if len(raw) > cap:
        ctx["repository"]["sample_files"] = []
        ctx["code_snippet"] = (ctx["code_snippet"] or "")[: max(200, cap // 3)]
    return ctx


def cache_key(provider: str, model: str | None, kind: str, ctx: dict) -> str:
    return hashlib.sha256(f"{PROMPT_VERSION}|{kind}|{provider}|{model}|{json.dumps(ctx, sort_keys=True, default=str)}".encode()).hexdigest()
