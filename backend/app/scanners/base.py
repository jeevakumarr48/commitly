"""Common scanner adapter interface and the normalized finding schema."""
from __future__ import annotations

import functools
import json
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..redaction import redact
from ..workspace import SKIP_DIRS, minimal_env

SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_RAW_BYTES = 2 * 1024 * 1024


def norm_severity(value: str | None, default: str = "medium") -> str:
    v = (value or "").strip().lower()
    return {
        "critical": "critical", "high": "high", "error": "high", "medium": "medium", "moderate": "medium",
        "warning": "medium", "low": "low", "info": "info", "informational": "info", "negligible": "info",
        "unknown": default, "": default,
    }.get(v, default)


@dataclass
class NormalizedFinding:
    scanner: str
    rule_id: str
    category: str  # sast | secret | dependency | iac | container
    severity: str
    title: str
    description: str | None = None
    file_path: str | None = None
    line: int | None = None
    end_line: int | None = None
    cwe: list[str] = field(default_factory=list)
    cve: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    references: list[str] = field(default_factory=list)
    severity_source: str = "scanner"  # scanner | default (scanner gave none)
    extra: dict = field(default_factory=dict)


@dataclass
class Component:
    name: str
    version: str | None
    type: str | None = None
    purl: str | None = None
    licenses: list[str] = field(default_factory=list)
    ecosystem: str | None = None
    manifest_path: str | None = None


@dataclass
class ParseResult:
    findings: list[NormalizedFinding] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)  # name -> file path (e.g. SBOM exports)


@dataclass
class ExecutionOutcome:
    status: str  # succeeded | failed | unavailable | timeout
    version: str | None = None
    duration_ms: int = 0
    raw: str = ""
    truncated: bool = False
    error: str | None = None
    result: ParseResult = field(default_factory=ParseResult)


class ScannerAdapter:
    name: str = ""
    binary: str = ""
    description: str = ""
    produces: str = "findings"  # findings | sbom
    install_hint: str = ""

    def __init__(self, binary_path: str | None = None):
        self._binary_path = binary_path

    # ---- discovery
    def executable(self) -> str | None:
        return self._binary_path or shutil.which(self.binary)

    def available(self) -> bool:
        return self.executable() is not None

    def version_args(self) -> list[str]:
        return ["--version"]

    def version(self) -> str | None:
        exe = self.executable()
        if not exe:
            return None
        return _probe_version(exe, tuple(self.version_args()))

    # ---- execution (overridden per scanner)
    def command(self, exe: str, src: Path, out_dir: Path) -> list[str]:
        raise NotImplementedError

    def output_file(self, out_dir: Path) -> Path:
        return out_dir / f"{self.name}.json"

    def parse(self, raw: str, src: Path, out_dir: Path) -> ParseResult:
        raise NotImplementedError

    def ok_exit_codes(self) -> set[int]:
        return {0}

    def run(self, src: Path, out_dir: Path, timeout: int) -> ExecutionOutcome:
        exe = self.executable()
        if not exe:
            return ExecutionOutcome(status="unavailable", error=f"{self.binary} not found on PATH. {self.install_hint}")
        out_dir.mkdir(parents=True, exist_ok=True)
        version = self.version()
        cmd = self.command(exe, src, out_dir)
        start = time.monotonic()
        try:
            # Argument list, no shell, minimal env, bounded time. Never executes repository code.
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=minimal_env(), cwd=str(out_dir))
        except subprocess.TimeoutExpired:
            return ExecutionOutcome(status="timeout", version=version, duration_ms=int((time.monotonic() - start) * 1000),
                                    error=f"Exceeded {timeout}s timeout")
        except OSError as e:
            return ExecutionOutcome(status="failed", version=version, error=f"Could not start scanner: {e}")
        duration = int((time.monotonic() - start) * 1000)
        out_file = self.output_file(out_dir)
        if proc.returncode not in self.ok_exit_codes() or not out_file.exists():
            err = redact((proc.stderr or proc.stdout or "").strip()[-800:])
            return ExecutionOutcome(status="failed", version=version, duration_ms=duration,
                                    error=f"exit code {proc.returncode}: {err}")
        raw = out_file.read_text(encoding="utf-8", errors="replace")
        try:
            parsed = self.parse(raw, src, out_dir)
        except (ValueError, KeyError, TypeError) as e:
            return ExecutionOutcome(status="failed", version=version, duration_ms=duration, error=f"Could not parse output: {e}")
        safe_raw = redact(raw)
        truncated = len(safe_raw) > MAX_RAW_BYTES
        return ExecutionOutcome(status="succeeded", version=version, duration_ms=duration,
                                raw=safe_raw[:MAX_RAW_BYTES], truncated=truncated, result=parsed)


def load_json(raw: str):
    raw = raw.strip()
    return json.loads(raw) if raw else {}


def rel_path(path: str | None, src: Path) -> str | None:
    if not path:
        return None
    p = Path(path)
    try:
        if p.is_absolute():
            p = p.resolve().relative_to(src.resolve())
    except ValueError:
        pass
    s = p.as_posix()
    return s[2:] if s.startswith("./") else s


def cwe_list(values) -> list[str]:
    out = []
    for v in values or []:
        m = re.search(r"CWE-(\d+)", str(v), re.I)
        if m:
            out.append(f"CWE-{m.group(1)}")
    return sorted(set(out))


EXCLUDE_GLOBS = sorted(SKIP_DIRS - {".git"})


@functools.lru_cache(maxsize=32)
def _probe_version(exe: str, args: tuple[str, ...]) -> str | None:
    """Cached per process: the binary does not change between scans, and a probe can take seconds."""
    try:
        out = subprocess.run([exe, *args], capture_output=True, text=True, timeout=90, env=minimal_env())
        return clean_version(out.stdout or out.stderr)
    except (OSError, subprocess.TimeoutExpired):
        return None


_SEMVER = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.]+)?)\b")


def clean_version(text: str | None) -> str | None:
    """Reduce a scanner's version banner to a bare number ("Version: 0.69.3" -> "0.69.3").

    Only top-level lines count, so Trivy's indented "Vulnerability DB / Version: 2" is ignored.
    A binary that answers without a number (a source build) is reported as such, never guessed.
    """
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return None
    top = [ln for ln in lines if not ln[:1].isspace()]
    labelled = [ln for ln in top if ln.lower().startswith("version")]
    # A "Version:" line is authoritative: never fall back to other numbers such as "GoVersion: go1.26.1".
    for ln in labelled or top[:1]:
        m = _SEMVER.search(ln)
        if m:
            return m.group(1)
    return "installed (no version reported)"
