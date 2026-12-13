"""Import-level reachability for dependency findings.

Static and conservative: Commitly parses the repository's own Python and JavaScript/TypeScript sources for
import statements (never executing them) and asks one question per vulnerable package: does any source
file import it?
  imported      evidence: the package is loaded by first-party code (file list recorded)
  not_imported  a DIRECT dependency that no source file imports: probably unused, or loaded indirectly
                (e.g. a framework plugin, a CLI tool such as gunicorn). Lower priority, never hidden.
  unknown       transitive dependencies, other ecosystems, or no readable source: no claim is made.
This is not call-graph analysis: an imported package may still never reach its vulnerable function."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", "site-packages", "vendor"}
PY_EXT, JS_EXT = {".py"}, {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
MAX_FILE = 1_000_000
MAX_FILES = 20_000
PY_MANIFESTS = re.compile(r"(^|/)(requirements[^/]*\.txt|Pipfile(\.lock)?|poetry\.lock|pyproject\.toml|setup\.py|setup\.cfg)$")
JS_MANIFESTS = re.compile(r"(^|/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml)$")
# Distribution name -> import name, where they differ.
PY_IMPORT_NAMES = {
    "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"], "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "opencv-python-headless": ["cv2"], "pyjwt": ["jwt"],
    "python-jose": ["jose"], "pycryptodome": ["Crypto"], "pycryptodomex": ["Cryptodome"], "protobuf": ["google.protobuf"],
    "djangorestframework": ["rest_framework"], "django-cors-headers": ["corsheaders"], "attrs": ["attr", "attrs"],
    "python-dotenv": ["dotenv"], "mysqlclient": ["MySQLdb"], "psycopg2-binary": ["psycopg2"], "pymongo": ["pymongo", "bson"],
    "setuptools": ["setuptools", "pkg_resources"], "msgpack-python": ["msgpack"], "python-multipart": ["multipart"],
    "pyopenssl": ["OpenSSL"], "google-api-python-client": ["googleapiclient"], "websocket-client": ["websocket"],
    "markupsafe": ["markupsafe"], "itsdangerous": ["itsdangerous"], "werkzeug": ["werkzeug"],
}
_PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w., ]+))", re.M)
_JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"./][^'"]*)['"]""")


@dataclass
class Index:
    py: dict[str, list[str]] = field(default_factory=dict)  # top-level module -> files
    js: dict[str, list[str]] = field(default_factory=dict)  # package name -> files
    direct_js: set[str] = field(default_factory=set)
    files_scanned: int = 0

    def summary(self) -> dict:
        return {"files_scanned": self.files_scanned, "python_modules": len(self.py), "js_packages": len(self.js)}


def _js_pkg(spec: str) -> str:
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") else parts[0]


def build_index(root: Path) -> Index:
    idx = Index()
    if not root or not root.is_dir():
        return idx
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            ext = p.suffix.lower()
            if name == "package.json" and "node_modules" not in p.parts:
                try:
                    pj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                    for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        idx.direct_js.update((pj.get(k) or {}).keys())
                except (ValueError, OSError, AttributeError):
                    pass
            if ext not in PY_EXT | JS_EXT or p.is_symlink():
                continue
            try:
                if p.stat().st_size > MAX_FILE:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            idx.files_scanned += 1
            rel = p.relative_to(root).as_posix()
            if ext in PY_EXT:
                for a, b in _PY_IMPORT.findall(text):
                    for mod in ([a] if a else [m.strip().split(" as ")[0] for m in b.split(",")]):
                        if mod:
                            for key in {mod.split(".")[0], ".".join(mod.split(".")[:2])}:
                                idx.py.setdefault(key, []).append(rel)
            else:
                for spec in _JS_IMPORT.findall(text):
                    idx.js.setdefault(_js_pkg(spec), []).append(rel)
            if idx.files_scanned >= MAX_FILES:
                return idx
    return idx


def _py_names(pkg: str) -> list[str]:
    key = pkg.lower().replace("_", "-")
    return PY_IMPORT_NAMES.get(key) or [pkg.replace("-", "_"), pkg.replace("-", "_").lower()]


def classify(package: str | None, manifest: str | None, idx: Index) -> tuple[str, list[str]]:
    if not package or not manifest or idx.files_scanned == 0:
        return "unknown", []
    if PY_MANIFESTS.search(manifest):
        files = sorted({f for n in _py_names(package) for f in idx.py.get(n, [])})
        if files:
            return "imported", files
        # Python manifests list direct requirements, except lockfiles which also hold transitive ones.
        return ("not_imported", []) if re.search(r"requirements[^/]*\.txt$|pyproject\.toml$|setup\.(py|cfg)$|Pipfile$", manifest) else ("unknown", [])
    if JS_MANIFESTS.search(manifest):
        files = sorted(set(idx.js.get(package, [])))
        if files:
            return "imported", files
        return ("not_imported", []) if package in idx.direct_js else ("unknown", [])
    return "unknown", []
