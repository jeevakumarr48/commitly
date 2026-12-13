"""License compliance: normalize scanner license strings to SPDX ids, classify them by obligation, and turn risky
licenses into findings that flow through the normal pipeline (release policies, PR gate, dashboard).

Evidence order: the license the scanner read from package metadata (Trivy / Syft). When it reports none and
SF_LICENSE_LOOKUP is on, Commitly asks the public package registry (PyPI JSON API, npm registry) for the declared
license of that exact name and version, and caches the answer on disk. Lookups are off by default so scans stay
fully offline. Nothing is guessed: a package with no evidence is reported as "unknown", never as permissive.

Categories, least to most restrictive for a team that ships closed-source or SaaS software:
  permissive        MIT, BSD, Apache-2.0, ISC ...                 no finding
  public-domain     Unlicense, CC0-1.0, 0BSD                        no finding
  weak-copyleft     LGPL, MPL, EPL, CDDL                            low:    changes to the library itself must be shared
  strong-copyleft   GPL, EUPL, OSL                                  medium: distributing the combined work requires GPL terms
  network-copyleft  AGPL, SSPL                                      high:   offering it over a network triggers source release
  source-available  BUSL, Elastic-2.0, Commons Clause, *-NC         high:   not open source; usage restrictions apply
  proprietary       npm "UNLICENSED", "Proprietary", "Commercial"   high:   no license to use it was granted
  unknown           no evidence, or an unrecognised string          no finding, counted as a coverage gap
Expressions: "A OR B" takes the least restrictive choice (you may pick either); "A AND B", "A WITH exception" and
comma-separated lists from scanners take the most restrictive (all apply). This is engineering triage, not legal advice.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from ..scanners.base import NormalizedFinding

RANK = {"public-domain": 0, "permissive": 0, "unknown": 1, "weak-copyleft": 2, "strong-copyleft": 3,
        "network-copyleft": 4, "source-available": 4, "proprietary": 4}
SEVERITY = {"weak-copyleft": "low", "strong-copyleft": "medium", "network-copyleft": "high",
            "source-available": "high", "proprietary": "high"}
RISKY = tuple(SEVERITY)
LABEL = {"permissive": "Permissive", "public-domain": "Public domain", "weak-copyleft": "Weak copyleft",
         "strong-copyleft": "Strong copyleft", "network-copyleft": "Network copyleft", "source-available": "Source-available",
         "proprietary": "Proprietary", "unknown": "Unknown"}
OBLIGATION = {
    "weak-copyleft": "Modifications to this library itself must be published under the same license; using it unmodified is usually fine.",
    "strong-copyleft": "Distributing software that includes it generally requires releasing the combined work under the same license.",
    "network-copyleft": "Letting users interact with it over a network (SaaS) requires offering them the full corresponding source.",
    "source-available": "Not an open-source license: production, competing or commercial use may be restricted.",
    "proprietary": "No open-source license was granted; you need a separate agreement with the author to use it.",
}

_IDS = {
    "permissive": "MIT MIT-0 X11 Apache-1.1 Apache-2.0 BSD-1-Clause BSD-2-Clause BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause ISC "
                  "Python-2.0 PSF-2.0 Zlib Artistic-2.0 BSL-1.0 Unicode-DFS-2016 Unicode-3.0 PostgreSQL NCSA HPND OpenSSL "
                  "CC-BY-3.0 CC-BY-4.0 BlueOak-1.0.0 UPL-1.0 W3C MS-PL Ruby AFL-3.0 OFL-1.1 Python-2.0.1 curl ZPL-2.1",
    "public-domain": "Unlicense CC0-1.0 0BSD WTFPL",
    "weak-copyleft": "LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MPL-1.1 "
                     "MPL-2.0 EPL-1.0 EPL-2.0 CDDL-1.0 CDDL-1.1 CPL-1.0 MS-RL",
    "strong-copyleft": "GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later EUPL-1.1 EUPL-1.2 OSL-3.0 CC-BY-SA-3.0 "
                       "CC-BY-SA-4.0 Sleepycat",
    "network-copyleft": "AGPL-1.0 AGPL-3.0-only AGPL-3.0-or-later SSPL-1.0 RPL-1.5",
    "source-available": "BUSL-1.1 Elastic-2.0 Commons-Clause PolyForm-Noncommercial-1.0.0 PolyForm-Shield-1.0.0 CC-BY-NC-4.0 "
                        "CC-BY-NC-SA-4.0 CC-BY-NC-ND-4.0 CC-BY-ND-4.0",
    "proprietary": "LicenseRef-Proprietary",
}
_SPDX = {i.lower(): cat for cat, ids in _IDS.items() for i in ids.split()}  # lower-case id -> category
_CANON = {i.lower(): i for ids in _IDS.values() for i in ids.split()}       # lower-case id -> canonical spelling

# Free-text names seen in package metadata and PyPI classifiers -> SPDX id
ALIASES = {
    "mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT", "expat license": "MIT",
    "apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0",
    "apache license": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0", "apache software license 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "new bsd license": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause", "3-clause bsd": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause", "bsd-3": "BSD-3-Clause",
    "simplified bsd": "BSD-2-Clause", "2-clause bsd": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause", "freebsd": "BSD-2-Clause",
    "isc license": "ISC", "isc license (iscl)": "ISC", "zlib/libpng": "Zlib", "zope public license": "ZPL-2.1",
    "python software foundation license": "PSF-2.0", "psf": "PSF-2.0", "psfl": "PSF-2.0", "psf license": "PSF-2.0",
    "historical permission notice and disclaimer (hpnd)": "HPND", "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "the unlicense": "Unlicense", "the unlicense (unlicense)": "Unlicense", "public domain": "Unlicense",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0", "cc0": "CC0-1.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mpl 2.0": "MPL-2.0", "mpl-2": "MPL-2.0", "mpl2": "MPL-2.0",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0", "eclipse public license 1.0": "EPL-1.0",
    "lgpl": "LGPL-2.1-or-later", "lgplv2": "LGPL-2.1-only", "lgplv2+": "LGPL-2.1-or-later", "lgplv3": "LGPL-3.0-only",
    "lgplv3+": "LGPL-3.0-or-later", "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only", "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "gnu library or lesser general public license (lgpl)": "LGPL-2.1-or-later",
    "gpl": "GPL-2.0-or-later", "gplv2": "GPL-2.0-only", "gplv2+": "GPL-2.0-or-later", "gplv3": "GPL-3.0-only", "gplv3+": "GPL-3.0-or-later",
    "gnu general public license (gpl)": "GPL-2.0-or-later", "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later", "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "agpl": "AGPL-3.0-only", "agplv3": "AGPL-3.0-only", "agplv3+": "AGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only", "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "server side public license": "SSPL-1.0", "business source license 1.1": "BUSL-1.1", "bsl 1.1": "BUSL-1.1",
    "elastic license 2.0": "Elastic-2.0", "elv2": "Elastic-2.0", "commons clause": "Commons-Clause",
    "unlicensed": "LicenseRef-Proprietary", "proprietary": "LicenseRef-Proprietary", "commercial": "LicenseRef-Proprietary",
    "other/proprietary license": "LicenseRef-Proprietary", "all rights reserved": "LicenseRef-Proprietary",
    # deprecated SPDX ids
    "gpl-2.0": "GPL-2.0-only", "gpl-2.0+": "GPL-2.0-or-later", "gpl-3.0": "GPL-3.0-only", "gpl-3.0+": "GPL-3.0-or-later",
    "lgpl-2.0": "LGPL-2.0-only", "lgpl-2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later", "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0+": "LGPL-3.0-or-later", "agpl-3.0": "AGPL-3.0-only", "agpl-3.0+": "AGPL-3.0-or-later",
}


@dataclass
class Verdict:
    ids: list[str]  # SPDX ids that decided the category ([] when unknown)
    category: str
    raw: str | None

    @property
    def expression(self) -> str:
        return " / ".join(self.ids) or (self.raw or "none reported")


def _one(token: str) -> tuple[str | None, str]:
    """Single license name -> (SPDX id or None, category)."""
    t = token.strip().strip("()[]\"'").strip()
    t = re.sub(r"^(license\s*::\s*)?(osi approved\s*::\s*)?", "", t, flags=re.I).strip()
    low = re.sub(r"\s+", " ", t.lower())
    if not low or low in ("unknown", "noassertion", "none", "other", "see license", "see license file", "custom"):
        return None, "unknown"
    sid = ALIASES.get(low) or _CANON.get(low) or _CANON.get(low.replace(" ", "-"))
    if sid is None and low.endswith("+"):
        return _one(t[:-1])
    if sid is None:
        for pat, guess in ((r"\baffero\b|\bagpl", "AGPL-3.0-only"), (r"(\blesser\b|\blgpl).*\b(v\s*)?3", "LGPL-3.0-only"),
                           (r"\blesser\b|\blgpl", "LGPL-2.1-or-later"), (r"(\bgnu general public\b|\bgpl).*\b(v\s*)?3", "GPL-3.0-only"),
                           (r"\bgnu general public\b|\bgpl", "GPL-2.0-or-later"), (r"\bmozilla\b", "MPL-2.0"),
                           (r"\bapache\b", "Apache-2.0"), (r"^mit\b", "MIT"), (r"\bbsd\b", "BSD-3-Clause")):
            if re.search(pat, low):
                sid = guess
                break
    if sid is None:
        return None, "unknown"
    return sid, _SPDX.get(sid.lower(), "unknown")


def classify(raw: str | list[str] | None) -> Verdict:
    """Classify a scanner/registry license value (string, SPDX expression or list) into one category."""
    parts = [p for p in (raw if isinstance(raw, list) else [raw or ""]) if p]
    text = ", ".join(parts)
    if not text.strip():
        return Verdict([], "unknown", None)
    worst_ids, worst = [], None
    for conj in re.split(r",|;|\s+AND\s+|\s+WITH\s+", text, flags=re.I):  # every term applies -> most restrictive wins
        if re.match(r"^\s*[\w.\-]+-exception\b", conj, flags=re.I) or "exception" in conj.lower():
            continue  # license exceptions (Classpath, LLVM, GCC) only relax the license they modify
        best_ids, best = [], None
        for alt in re.split(r"\s+OR\s+|\s*/\s*(?=[A-Za-z])", conj, flags=re.I):  # choice -> least restrictive wins
            sid, cat = _one(alt)
            if best is None or RANK[cat] < RANK[best]:
                best_ids, best = ([sid] if sid else []), cat
        if best is None:
            continue
        if worst is None or RANK[best] > RANK[worst]:
            worst_ids, worst = best_ids, best
        elif RANK[best] == RANK[worst]:
            worst_ids += [i for i in best_ids if i not in worst_ids]
    return Verdict(worst_ids, worst or "unknown", text[:200])


# ---------------------------------------------------------------- registry lookup (opt-in)
_NAME = re.compile(r"^(@[a-z0-9][\w.\-]*/)?[A-Za-z0-9][\w.\-]{0,200}$")
_VER = re.compile(r"^[\w.\-+!]{1,80}$")
_lock = threading.Lock()


def _cache_path() -> Path:
    from ..config import get_settings
    return Path(get_settings().data_dir) / "license_cache.json"


def _load_cache() -> dict:
    try:
        return json.loads(_cache_path().read_text())
    except (OSError, ValueError):
        return {}


def _registry_url(ecosystem: str, name: str, version: str | None) -> str | None:
    if not _NAME.match(name) or (version and not _VER.match(version)):
        return None
    q = urllib.parse.quote
    if ecosystem in ("pip", "pipenv", "poetry", "pypi", "python"):
        return f"https://pypi.org/pypi/{q(name)}/{q(version)}/json" if version else f"https://pypi.org/pypi/{q(name)}/json"
    if ecosystem in ("npm", "yarn", "pnpm", "node"):
        return f"https://registry.npmjs.org/{q(name, safe='@')}/{q(version or 'latest')}"
    return None


def _from_registry_doc(ecosystem: str, doc: dict) -> str | None:
    if ecosystem in ("npm", "yarn", "pnpm", "node"):
        lic = doc.get("license")
        if isinstance(lic, dict):
            lic = lic.get("type")
        if not lic and isinstance(doc.get("licenses"), list):
            lic = " OR ".join(x.get("type", "") for x in doc["licenses"] if isinstance(x, dict))
        return str(lic)[:200] if lic else None
    info = doc.get("info") or {}
    if info.get("license_expression"):
        return str(info["license_expression"])[:200]
    lic = (info.get("license") or "").strip()
    if lic and len(lic) <= 80 and "\n" not in lic and classify(lic).category != "unknown":
        return lic
    cls = [c.split("::")[-1].strip() for c in info.get("classifiers") or [] if c.startswith("License ::") and "OSI Approved ::" in c
           or c.startswith("License :: Other/Proprietary")]
    return " OR ".join(cls)[:200] if cls else None


def _fetch(url: str, timeout: float) -> dict | None:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "commitly-license-check"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https registry hosts only
            return json.loads(r.read(4 * 1024 * 1024))
    except Exception:  # noqa: BLE001 - offline, 404, rate limit: evidence stays "unknown"
        return None


def lookup_many(packages: list[tuple[str, str, str | None]], limit: int = 400, timeout: float = 6.0,
                fetch=_fetch) -> dict[tuple[str, str, str | None], str | None]:
    """(ecosystem, name, version) -> declared license from the public registry. Cached on disk (hits and misses)."""
    with _lock:
        cache = _load_cache()
    out, todo = {}, []
    for p in dict.fromkeys(packages):
        key = "|".join(x or "" for x in p)
        if key in cache:
            out[p] = cache[key]
        elif len(todo) < limit and _registry_url(*p):
            todo.append(p)
    def one(p):
        doc = fetch(_registry_url(*p), timeout)
        return p, (_from_registry_doc(p[0], doc) if doc is not None else None), doc is not None
    if todo:
        with ThreadPoolExecutor(8) as ex:
            results = list(ex.map(one, todo))
        with _lock:
            cache = _load_cache()
            for p, lic, answered in results:
                out[p] = lic
                if answered:  # cache definitive answers only; retry network failures next scan
                    cache["|".join(x or "" for x in p)] = lic
            try:
                _cache_path().parent.mkdir(parents=True, exist_ok=True)
                _cache_path().write_text(json.dumps(cache))
            except OSError:
                pass
    return out


# ---------------------------------------------------------------- findings
def enrich(deps: list, enabled: bool) -> int:
    """Fill missing licenses on scanner components (list of (scanner, Component)) from registries. Returns count filled."""
    if not enabled:
        return 0
    missing = [(c.ecosystem or "", c.name, c.version) for _, c in deps if not c.licenses and c.name]
    if not missing:
        return 0
    got = lookup_many(missing)
    filled = 0
    for _, c in deps:
        lic = got.get((c.ecosystem or "", c.name, c.version)) if not c.licenses else None
        if lic:
            c.licenses = [lic]
            c.license_source = "registry"
            filled += 1
    return filled


def findings_for(deps: list) -> list[NormalizedFinding]:
    """One finding per (manifest, package) whose license falls into a risky category."""
    out, seen = [], set()
    for _, c in deps:
        v = classify(c.licenses)
        key = (c.manifest_path, c.name, v.category)
        if v.category not in RISKY or key in seen:
            continue
        seen.add(key)
        src = "the package registry" if getattr(c, "license_source", None) == "registry" else "package metadata"
        out.append(NormalizedFinding(
            scanner="license", rule_id=f"license/{v.category}", category="license", severity=SEVERITY[v.category],
            title=f"{LABEL[v.category]} license: {c.name} {c.version or ''} ({v.raw})".replace("  ", " "),
            description=f"{OBLIGATION[v.category]} License evidence: {v.raw} (from {src}).",
            file_path=c.manifest_path, package_name=c.name, package_version=c.version,
            extra={"license": v.expression, "license_category": v.category, "license_evidence": src}))
    return out


def report(rows: list[dict]) -> dict:
    """Summarise rows of {name, version, ecosystem, manifest, license, direct} for the licenses page."""
    pkgs, by_cat, by_id = [], {}, {}
    for r in rows:
        v = classify(r.get("license"))
        by_cat[v.category] = by_cat.get(v.category, 0) + 1
        for i in v.ids:
            by_id[i] = by_id.get(i, 0) + 1
        pkgs.append({**r, "spdx": v.ids, "category": v.category, "severity": SEVERITY.get(v.category)})
    pkgs.sort(key=lambda p: (-RANK[p["category"]], p["name"].lower()))
    total = len(pkgs)
    known = total - by_cat.get("unknown", 0)
    return {"total": total, "with_evidence": known, "coverage": round(100 * known / total, 1) if total else None,
            "by_category": {c: by_cat.get(c, 0) for c in RANK}, "by_license": dict(sorted(by_id.items(), key=lambda x: -x[1])),
            "risky": sum(by_cat.get(c, 0) for c in RISKY), "packages": pkgs,
            "categories": [{"key": c, "label": LABEL[c], "severity": SEVERITY.get(c), "obligation": OBLIGATION.get(c)} for c in RANK]}
