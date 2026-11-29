"""Static patch validation. Checks are recorded honestly: a skipped check is 'skipped', never 'pass'."""
from __future__ import annotations

import ast
import re
from pathlib import Path

from ..models import PatchValidation


def validate_patch(db, patch, finding, repo) -> None:
    checks = []
    if not patch.diff:
        checks.append(("applies_cleanly", "skipped", "No diff generated; suggestion is illustrative"))
    else:
        root = Path(repo.workspace_path or "").resolve()
        p = (root / finding.file_path).resolve()
        old = next((l[1:] for l in patch.diff.splitlines() if l.startswith("-") and not l.startswith("---")), None)
        new = next((l[1:] for l in patch.diff.splitlines() if l.startswith("+") and not l.startswith("+++")), None)
        if p.is_relative_to(root) and p.is_file():
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            ok = finding.line and finding.line <= len(lines) and lines[finding.line - 1] == old
            checks.append(("applies_cleanly", "pass" if ok else "fail", "Original line matches workspace" if ok else "Workspace line differs"))
            if ok and p.suffix == ".py":
                patched = lines[:]
                patched[finding.line - 1] = new
                try:
                    ast.parse("\n".join(patched))
                    checks.append(("python_syntax", "pass", "Patched file parses"))
                except SyntaxError as e:
                    checks.append(("python_syntax", "fail", f"SyntaxError: {e.msg} line {e.lineno}"))
            else:
                checks.append(("syntax", "skipped", f"No offline syntax checker for {p.suffix or 'this file'}"))
        else:
            checks.append(("applies_cleanly", "skipped", "Source workspace unavailable"))
    checks.append(("rescan_rule", "skipped", "Upload the fixed code and rescan to confirm the finding resolves"))
    for name, result, details in checks:
        db.add(PatchValidation(patch_id=patch.id, check=name, result=result, details=details))
    if any(r == "fail" for _, r, _ in checks):
        patch.confidence = round(patch.confidence * 0.5, 2)
    patch.confidence_factors = {**(patch.confidence_factors or {}),
                                "static_validation": ", ".join(f"{n}:{r}" for n, r, _ in checks)}
