"""Incremental pull-request scanning: scan only what changed, with only the scanners that care.

Given the default-branch workspace (baseline) and the PR head, per-file SHA-256 hashes give the
changed and deleted files. Then:
  * Semgrep, Gitleaks  -> run on a 'delta' copy holding only the changed files (paths preserved,
                          so fingerprints match a full scan exactly)
  * Checkov            -> run on the delta only if an IaC file changed (Terraform, Docker, YAML, JSON)
  * Trivy, Syft        -> run on the full head only if a dependency manifest or lockfile changed
Anything else is recorded as 'skipped'. Unchanged files cannot introduce findings, so the
differential gate gives the same answer as a full scan, much faster on large repositories."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from ..workspace import SKIP_DIRS

MANIFESTS = ("requirements*.txt", "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
             "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "pom.xml",
             "build.gradle", "build.gradle.kts", "gradle.lockfile", "Gemfile", "Gemfile.lock", "Cargo.toml", "Cargo.lock",
             "composer.json", "composer.lock", "*.csproj", "packages.lock.json")
IAC = ("*.tf", "*.tfvars", "*.hcl", "Dockerfile", "Dockerfile.*", "*.dockerfile", "*.yaml", "*.yml", "*.json", "*.template")
DELTA_SCANNERS = {"semgrep", "gitleaks"}


def _match(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def file_hashes(root: Path) -> dict[str, str]:
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for n in filenames:
            p = Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                continue
            h = hashlib.sha256()
            with open(p, "rb") as f:
                while chunk := f.read(1 << 16):
                    h.update(chunk)
            out[p.relative_to(root).as_posix()] = h.hexdigest()
    return out


@dataclass
class Plan:
    changed: list[str]
    deleted: list[str]
    total_files: int
    delta_dir: Path
    targets: dict[str, Path | None] = field(default_factory=dict)  # scanner -> path to scan, None = skip
    reasons: dict[str, str] = field(default_factory=dict)

    def summary(self) -> dict:
        return {"mode": "incremental", "changed_files": len(self.changed), "deleted_files": len(self.deleted),
                "total_files": self.total_files, "changed_sample": self.changed[:20],
                "skipped_scanners": sorted(k for k, v in self.targets.items() if v is None)}

    def in_scope(self, file_path: str | None, category: str) -> bool:
        """Could this scan have re-observed a finding at file_path? Used to count 'fixed' honestly."""
        if category in ("dependency", "license"):
            return self.targets.get("trivy") is not None
        touched = set(self.changed) | set(self.deleted)
        return bool(file_path) and file_path in touched


def build_plan(base: Path, head: Path, delta_dir: Path, scanners: list[str]) -> Plan:
    b, h = file_hashes(base), file_hashes(head)
    changed = sorted(k for k, v in h.items() if b.get(k) != v)
    deleted = sorted(set(b) - set(h))
    if delta_dir.exists():
        shutil.rmtree(delta_dir)
    delta_dir.mkdir(parents=True)
    for rel in changed:
        dst = delta_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(head / rel, dst)
    names = [Path(c).name for c in changed]
    manifests = any(_match(n, MANIFESTS) for n in names)
    iac = any(_match(n, IAC) for n in names)
    plan = Plan(changed, deleted, len(h), delta_dir)
    for s in scanners:
        if s in DELTA_SCANNERS:
            plan.targets[s] = delta_dir if changed else None
            plan.reasons[s] = f"{len(changed)} changed file(s)" if changed else "No files changed"
        elif s == "checkov":
            plan.targets[s] = delta_dir if iac else None
            plan.reasons[s] = "IaC files changed" if iac else "No infrastructure files changed"
        elif s in ("trivy", "syft"):
            plan.targets[s] = head if manifests else None
            plan.reasons[s] = "Dependency manifest changed" if manifests else "No dependency manifests changed"
        else:
            plan.targets[s] = head
    return plan
