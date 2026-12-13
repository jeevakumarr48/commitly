"""Pre-commit check: stop secrets and serious code flaws before they ever reach git history.

Scans only the STAGED content of staged files (what will actually be committed, read from the git index,
not the working tree) with Gitleaks and Semgrep. Blocks the commit on any secret or on a critical/high
code finding. Secret values are never printed. Needs no Commitly server and no database.

    python -m app.cli precommit            # run by the hook
    python -m app.cli install-hook         # writes .git/hooks/pre-commit for this repository
Bypass once, consciously: git commit --no-verify"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_FILE = 1_000_000
BLOCK_SAST = {"critical", "high"}
HOOK = """#!/bin/sh
# Installed by Commitly: blocks commits that add secrets or critical/high code flaws.
PYTHONPATH="{app_dir}${{PYTHONPATH:+:$PYTHONPATH}}" exec "{python}" -m app.cli precommit
"""


def _git(*args: str, cwd: Path) -> bytes:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=True, timeout=30).stdout


def staged_files(repo: Path) -> list[str]:
    out = _git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z", cwd=repo)
    return [p for p in out.decode("utf-8", errors="replace").split("\0") if p]


def export_staged(repo: Path, dest: Path) -> list[str]:
    """Writes the index version of each staged file under dest. Returns the paths written."""
    written = []
    for rel in staged_files(repo):
        if rel.startswith("/") or ".." in Path(rel).parts:
            continue
        try:
            blob = _git("show", f":{rel}", cwd=repo)
        except subprocess.CalledProcessError:
            continue
        if len(blob) > MAX_FILE or b"\0" in blob[:8000]:  # skip big and binary files
            continue
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(blob)
        written.append(rel)
    return written


def check(repo: Path, out=sys.stdout) -> int:
    from .scanners.adapters import GitleaksAdapter, SemgrepAdapter
    t0 = time.monotonic()
    try:
        repo = Path(_git("rev-parse", "--show-toplevel", cwd=repo).decode().strip())
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("commitly: not inside a git repository", file=out)
        return 2
    with tempfile.TemporaryDirectory(prefix="commitly-pre-") as tmp:
        src = Path(tmp) / "src"
        src.mkdir()
        files = export_staged(repo, src)
        if not files:
            return 0
        blockers, ran, missing = [], [], []
        for adapter in (GitleaksAdapter(), SemgrepAdapter()):
            if not adapter.executable():
                missing.append(adapter.name)
                continue
            res = adapter.run(src, Path(tmp) / f"out-{adapter.name}", timeout=120)
            if res.status != "succeeded":
                print(f"commitly: {adapter.name} {res.status}: {res.error or ''}"[:300], file=out)
                continue
            ran.append(adapter.name)
            for f in res.result.findings:
                if f.category == "secret" or (f.category == "sast" and f.severity in BLOCK_SAST):
                    blockers.append(f)
    took = time.monotonic() - t0
    if missing:
        print(f"commitly: skipped {', '.join(missing)} (not installed)", file=out)
    if not blockers:
        print(f"commitly: {len(files)} staged file(s) clean ({', '.join(ran) or 'no scanners'}, {took:.1f}s)", file=out)
        return 0
    unique = {}
    for f in sorted(blockers, key=lambda x: (x.file_path or "", x.line or 0)):
        unique.setdefault((f.file_path, f.line, f.category), f)  # Gitleaks and Semgrep often report the same secret
    print(f"commitly: commit blocked, {len(unique)} issue(s) in staged changes:", file=out)
    for f in unique.values():
        what = "secret" if f.category == "secret" else f.severity
        # Title only: never the matched value.
        print(f"  {f.file_path}:{f.line or '?'}  [{what}] {f.title[:120]}", file=out)
    print("Fix or remove these, then commit again. To bypass once on purpose: git commit --no-verify", file=out)
    return 1


def install_hook(repo: Path, app_dir: Path) -> Path:
    git_dir = Path(_git("rev-parse", "--git-dir", cwd=repo).decode().strip())
    git_dir = git_dir if git_dir.is_absolute() else (repo / git_dir)
    hook = git_dir / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    if hook.exists() and "Installed by Commitly" not in hook.read_text(errors="replace"):
        raise FileExistsError(f"{hook} already exists and is not Commitly's; add `python -m app.cli precommit` to it yourself")
    hook.write_text(HOOK.format(python=sys.executable, app_dir=app_dir.resolve()))
    hook.chmod(0o755)
    return hook
