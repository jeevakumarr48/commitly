"""Isolated source workspaces: secure ZIP extraction and safe shallow git clones.

Repository content is untrusted. Nothing from it is ever executed: no install scripts,
no git hooks, no submodules, no symlinks followed.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

from .config import get_settings

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target", "vendor"}


class WorkspaceError(ValueError):
    """Raised for rejected or unsafe input. Message is safe to show to the user."""


def workspace_root() -> Path:
    root = (get_settings().data_dir / "workspaces").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def repo_workspace(repo_id: str) -> Path:
    if not repo_id.isalnum():
        raise WorkspaceError("Invalid repository id")
    return workspace_root() / repo_id


def _reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onexc=_force_remove)
    path.mkdir(parents=True)


def _force_remove(func, path, _exc):  # read-only files on Windows (.git objects)
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _safe_member_path(name: str) -> PurePosixPath | None:
    """Return a safe relative path for an archive member, or None to skip it. Raises on traversal."""
    norm = name.replace("\\", "/")
    p = PurePosixPath(norm)
    if p.is_absolute() or norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        raise WorkspaceError(f"Archive contains an absolute path: {name[:120]}")
    if any(part == ".." for part in p.parts):
        raise WorkspaceError(f"Archive contains a path traversal entry: {name[:120]}")
    parts = [x for x in p.parts if x not in ("", ".")]
    if not parts or parts[0] == "__MACOSX":
        return None
    return PurePosixPath(*parts)


def extract_zip(archive: Path, dest: Path) -> dict:
    """Extract a ZIP into dest with size, count, traversal and symlink protections."""
    s = get_settings()
    max_total = s.max_extracted_mb * 1024 * 1024
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as e:
        raise WorkspaceError("File is not a valid ZIP archive") from e

    with zf:
        infos = zf.infolist()
        if len(infos) > s.max_archive_files:
            raise WorkspaceError(f"Archive has too many entries ({len(infos)} > {s.max_archive_files})")
        declared = sum(i.file_size for i in infos)
        if declared > max_total:
            raise WorkspaceError(f"Archive expands beyond {s.max_extracted_mb} MB")

        _reset_dir(dest)
        root = dest.resolve()
        written = files = skipped = 0
        for info in infos:
            rel = _safe_member_path(info.filename)
            if rel is None:
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                skipped += 1  # never materialize symlinks from untrusted archives
                continue
            target = (root / rel).resolve()
            if not target.is_relative_to(root):
                raise WorkspaceError("Archive entry escapes the workspace")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                # Stream with a running cap: declared sizes can lie (zip bombs).
                while chunk := src.read(64 * 1024):
                    written += len(chunk)
                    if written > max_total:
                        raise WorkspaceError(f"Archive expands beyond {s.max_extracted_mb} MB")
                    out.write(chunk)
            files += 1
    _collapse_single_root(dest)
    return {"files": files, "bytes": written, "symlinks_skipped": skipped}


def _collapse_single_root(dest: Path) -> None:
    """GitHub-style archives wrap everything in one top folder; flatten it."""
    entries = list(dest.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        tmp = dest.parent / (dest.name + ".tmp")
        inner.rename(tmp)
        dest.rmdir()
        tmp.rename(dest)


def git_clone(url: str, branch: str, dest: Path, timeout: int = 120, depth: int = 1) -> str | None:
    """Shallow clone (depth commits, default 1) without hooks, submodules, LFS smudge or credential prompts. Returns HEAD sha."""
    if not url.startswith("https://"):
        raise WorkspaceError("Only https:// git URLs are supported")
    if shutil.which("git") is None:
        raise WorkspaceError("git is not installed on the Commitly host")
    _reset_dir(dest)
    env = {**_minimal_env(), "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", "-c", "core.symlinks=false",
           "clone", "--depth", str(max(1, int(depth))), "--single-branch", "--no-tags", "--branch", branch, "--", url, str(dest)]
    try:
        subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=True)
    except subprocess.TimeoutExpired as e:
        raise WorkspaceError("git clone timed out") from e
    except subprocess.CalledProcessError as e:
        raise WorkspaceError(f"git clone failed: {(e.stderr or '').strip()[-300:]}") from e
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, env=env, timeout=15)
    return head.stdout.strip() or None


def _minimal_env() -> dict[str, str]:
    """Pass only what tools need; never leak SF_* secrets to subprocesses."""
    keep = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "LANG", "HTTPS_PROXY", "HTTP_PROXY",
            "NO_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "XDG_CACHE_HOME", "LOCALAPPDATA", "APPDATA")
    return {k: v for k, v in os.environ.items() if k in keep}


def content_hash(root: Path) -> str:
    """Stable hash of file paths + contents, used to skip rescanning unchanged sources."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            h.update(str(p.relative_to(root).as_posix()).encode())
            with open(p, "rb") as f:
                while chunk := f.read(1 << 16):
                    h.update(chunk)
    return h.hexdigest()


minimal_env = _minimal_env
