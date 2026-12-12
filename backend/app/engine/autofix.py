"""One-click auto-fix: turns open findings into a concrete, reviewable change set.

Fixes are deterministic and conservative:
  * dependency bumps: pinned Python requirements (pkg==x.y.z) and npm package.json entries are moved to
    the lowest published version that fixes EVERY open advisory for that package (taken from Trivy);
  * code fixes: only rules with an exact mechanical rewrite (e.g. yaml.load -> yaml.safe_load). Anything
    needing judgment (SQL injection, secrets) is listed as manual, never guessed.
The change set can be downloaded as a patch, verified by a real differential rescan, or opened as a
GitHub pull request. Nothing is ever merged or pushed to the default branch."""
from __future__ import annotations

import difflib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai import rule_based
from ..models import Finding, Repository


@dataclass
class FixItem:
    kind: str  # dependency | code
    file: str
    title: str
    before: str
    after: str
    finding_ids: list[str] = field(default_factory=list)
    line: int | None = None
    note: str | None = None


@dataclass
class FixSet:
    items: list[FixItem]
    manual: list[dict]
    files: dict[str, str]  # path -> new content
    diff: str

    def to_dict(self) -> dict:
        return {"items": [asdict(i) for i in self.items], "manual": self.manual, "files_changed": sorted(self.files),
                "diff": self.diff, "fixes_findings": sum(len(i.finding_ids) for i in self.items)}


def _v(s: str) -> Version | None:
    try:
        return Version(s.strip().lstrip("v^~=<>"))
    except (InvalidVersion, AttributeError):
        return None


def target_version(installed: str, fixed_fields: list[str]) -> str | None:
    """Lowest version that fixes every advisory. Each advisory may list several fixed versions
    (e.g. '2.3.2, 3.0.1' for two release lines); per advisory take the lowest one above installed."""
    cur = _v(installed)
    if cur is None:
        return None
    need = []
    for field_ in fixed_fields:
        cands = sorted(v for v in (_v(x) for x in (field_ or "").split(",")) if v and v > cur)
        if not cands:
            return None  # one advisory has no fix: bumping would not clear the package
        same_major = [c for c in cands if c.major == cur.major]
        need.append(same_major[0] if same_major else cands[0])
    return str(max(need)) if need else None


def _read(root: Path, rel: str) -> str | None:
    p = (root / rel).resolve()
    if not p.is_relative_to(root.resolve()) or not p.is_file() or p.stat().st_size > 2_000_000:
        return None
    return p.read_text(encoding="utf-8", errors="replace")


def apply_dependency(content: str, file: str, pkg: str, installed: str, target: str) -> str | None:
    name = Path(file).name
    if name.startswith("requirements") and name.endswith(".txt"):
        new = re.sub(rf"(?im)^(\s*{re.escape(pkg)}\s*==\s*){re.escape(installed)}(\s*(?:#.*)?)$", rf"\g<1>{target}\g<2>", content)
    elif name == "package.json":
        new = re.sub(rf'("{re.escape(pkg)}"\s*:\s*")([\^~]?){re.escape(installed)}(")', rf"\g<1>\g<2>{target}\g<3>", content)
    else:
        return None
    return new if new != content else None


def apply_code(content: str, line_no: int, expected: str | None, new_line: str) -> str | None:
    lines = content.splitlines(keepends=True)
    if not 1 <= line_no <= len(lines):
        return None
    old = lines[line_no - 1]
    if expected is not None and old.rstrip("\r\n") != expected:
        return None  # file changed since the scan: refuse rather than patch the wrong line
    eol = old[len(old.rstrip("\r\n")):]
    lines[line_no - 1] = new_line + eol
    return "".join(lines)


def _converge(files: dict[str, str], targets: dict[tuple[str, str, str], str], rounds: int = 3) -> dict[tuple[str, str], int]:
    """The lowest fixed version can carry advisories of its own that were published later. Re-check every bumped
    Python manifest with Trivy's local database and move each package forward until its target is clean (or no
    fix exists). npm targets are not re-checked: Trivy needs a lockfile, which only `npm install` can produce.
    Returns the advisories still open on a target, per (manifest, package)."""
    import tempfile
    from ..scanners.adapters import TrivyAdapter
    trivy = TrivyAdapter()
    remaining: dict[tuple[str, str], int] = {}
    if not trivy.executable():
        return remaining
    py = {m for (m, _, _) in targets if Path(m).name.startswith("requirements") and m.endswith(".txt")}
    for _ in range(rounds):
        if not py:
            break
        with tempfile.TemporaryDirectory() as tmp:
            for m in py:
                (Path(tmp) / "src" / m).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / "src" / m).write_text(files[m], encoding="utf-8")
            out = trivy.run(Path(tmp) / "src", Path(tmp) / "out", timeout=120)
        if out.status != "succeeded":
            break
        advisories: dict[tuple[str, str, str], list[str]] = {}
        for f in out.result.findings:
            advisories.setdefault((f.file_path or "", (f.package_name or "").lower(), f.package_version or ""), []).append(f.fixed_version or "")
        moved = False
        remaining = {}
        for key, tgt in list(targets.items()):
            manifest, pkg, installed = key
            fixed = advisories.get((manifest, pkg.lower(), tgt))
            if not fixed:
                continue
            nxt = target_version(tgt, fixed)
            new = apply_dependency(files[manifest], manifest, pkg, tgt, nxt) if nxt else None
            if new:
                files[manifest], targets[key], moved = new, nxt, True
            else:
                remaining[(manifest, pkg)] = len(fixed)
        if not moved:
            break
    return remaining


def _manifest_for(f: Finding, root: Path) -> str | None:
    """Trivy reports the lockfile for npm; the version a developer edits lives in package.json next to it."""
    if not f.file_path:
        return None
    p = Path(f.file_path)
    if p.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        pj = (p.parent / "package.json").as_posix()
        return pj if _read(root, pj) is not None else None
    return f.file_path


def build(db: Session, repo: Repository, root: Path | None = None, converge: bool = True) -> FixSet:
    root = root or Path(repo.workspace_path or "")
    open_ = db.scalars(select(Finding).where(Finding.repository_id == repo.id, Finding.status == "open")).all()
    files: dict[str, str] = {}
    items: list[FixItem] = []
    manual: list[dict] = []

    # 1. dependency bumps, grouped per manifest + package
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in open_:
        if f.category == "dependency" and f.package_name and f.package_version:
            m = _manifest_for(f, root)
            if m:
                groups.setdefault((m, f.package_name, f.package_version), []).append(f)
    targets: dict[tuple[str, str, str], str] = {}
    for (manifest, pkg, installed), fs in sorted(groups.items()):
        tgt = target_version(installed, [f.fixed_version or "" for f in fs])
        if not tgt:
            manual.append({"title": f"{pkg} {installed}", "file": manifest, "reason": "No published version fixes every advisory"})
            continue
        cur = files.get(manifest) or _read(root, manifest)
        new = apply_dependency(cur or "", manifest, pkg, installed, tgt) if cur else None
        if not new:
            manual.append({"title": f"{pkg} {installed} → {tgt}", "file": manifest,
                           "reason": "Transitive dependency or unpinned version: upgrade its parent package"})
            continue
        files[manifest] = new
        targets[(manifest, pkg, installed)] = tgt
    remaining = _converge(files, targets) if converge else {}
    for (manifest, pkg, installed), tgt in targets.items():
        fs = groups[(manifest, pkg, installed)]
        notes = []
        if (_v(tgt) and _v(installed)) and _v(tgt).major != _v(installed).major:
            notes.append("major version upgrade: check the changelog for breaking changes")
        if Path(manifest).name == "package.json":
            notes.append("run `npm install` to refresh package-lock.json")
        if remaining.get((manifest, pkg)):
            notes.append(f"{remaining[(manifest, pkg)]} newer advisor{'y' if remaining[(manifest, pkg)] == 1 else 'ies'} on {tgt} have no fix yet")
        items.append(FixItem("dependency", manifest, f"Upgrade {pkg} {installed} → {tgt}", f"{pkg} {installed}", f"{pkg} {tgt}",
                             [f.id for f in fs], note="; ".join(notes) or None))

    # 2. mechanical code fixes
    for f in sorted((x for x in open_ if x.category in ("sast", "iac") and x.file_path and x.line), key=lambda x: (x.file_path, x.line)):
        cur = files.get(f.file_path) or _read(root, f.file_path)
        if cur is None:
            continue
        lines = cur.splitlines()
        line = lines[f.line - 1] if 0 < f.line <= len(lines) else None
        new_line = rule_based.line_fix(f, line) if line is not None else None
        new = apply_code(cur, f.line, line, new_line) if new_line else None
        if not new:
            if f.severity in ("critical", "high"):
                manual.append({"title": f.title[:120], "file": f"{f.file_path}:{f.line}", "reason": "Needs a design change; no safe mechanical rewrite"})
            continue
        files[f.file_path] = new
        items.append(FixItem("code", f.file_path, f.title[:160], line.strip(), new_line.strip(), [f.id], line=f.line))
    for f in open_:
        if f.category == "secret":
            manual.append({"title": f.title[:120], "file": f"{f.file_path}:{f.line}", "reason": "Rotate the secret and load it from the environment"})

    diff = "".join(
        "".join(difflib.unified_diff((_read(root, p) or "").splitlines(keepends=True), files[p].splitlines(keepends=True),
                                     fromfile=f"a/{p}", tofile=f"b/{p}"))
        for p in sorted(files))
    return FixSet(items, manual, files, diff)


def write_copy(src: Path, dest: Path, fs: FixSet) -> Path:
    """A full copy of the workspace with the fixes applied, for verification by rescan."""
    import shutil
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest, symlinks=False, ignore_dangling_symlinks=True)
    for rel, text in fs.files.items():
        (dest / rel).write_text(text, encoding="utf-8")
    return dest


def pr_body(fs: FixSet) -> str:
    lines = ["Automated security fixes proposed by **Commitly**. Review before merging; nothing is merged automatically.", ""]
    for i in fs.items:
        lines.append(f"- **{i.title}** in `{i.file}`" + (f" ({i.note})" if i.note else ""))
    if fs.manual:
        lines += ["", "Needs a human (not changed here):"] + [f"- {m['title']} in `{m['file']}`: {m['reason']}" for m in fs.manual[:20]]
    lines += ["", "<sub>Generated by Commitly. " + json.dumps({"fixes_findings": sum(len(i.finding_ids) for i in fs.items)}) + "</sub>"]
    return "\n".join(lines)
