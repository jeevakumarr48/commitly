"""Maps findings to OWASP Top 10 (2021) and the CWE Top 25 (2024) for compliance reporting.

Mapping order: a finding's CWE ids (OWASP's own CWE lists per category), then its category for scanners that
report no CWE (dependency/container -> A06, IaC -> A05, secret -> A07). Anything left is "Unmapped": it is
counted and listed, never forced into a category."""
from __future__ import annotations

OWASP_2021 = {
    "A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection", "A04": "Insecure Design",
    "A05": "Security Misconfiguration", "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures", "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures", "A10": "Server-Side Request Forgery",
}
_CWES = {
    "A01": [22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552,
            566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275],
    "A02": [261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523,
            720, 757, 759, 760, 780, 818, 916],
    "A03": [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138, 184, 470, 471,
            564, 610, 643, 644, 652, 917, 1336],
    "A04": [73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522,
            525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173],
    "A05": [2, 11, 13, 15, 16, 260, 315, 489, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
    "A06": [937, 1035, 1104],
    "A07": [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216],
    "A08": [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    "A09": [117, 223, 532, 778],
    "A10": [918],
}
CWE_TO_OWASP = {f"CWE-{c}": k for k, v in _CWES.items() for c in v}
CATEGORY_TO_OWASP = {"dependency": "A06", "container": "A06", "iac": "A05", "secret": "A07"}
CWE_TOP25_2024 = ["CWE-79", "CWE-787", "CWE-89", "CWE-352", "CWE-22", "CWE-125", "CWE-78", "CWE-416", "CWE-862", "CWE-434",
                  "CWE-94", "CWE-20", "CWE-77", "CWE-287", "CWE-269", "CWE-502", "CWE-200", "CWE-863", "CWE-918", "CWE-119",
                  "CWE-476", "CWE-798", "CWE-190", "CWE-400", "CWE-306"]
SEV = ["critical", "high", "medium", "low", "info"]


def owasp_for(f) -> tuple[str | None, str]:
    """(category id or None, how it was mapped: 'cwe' or 'category')."""
    for c in f.cwe or []:
        if c in CWE_TO_OWASP:
            return CWE_TO_OWASP[c], "cwe"
    if f.category in CATEGORY_TO_OWASP:
        return CATEGORY_TO_OWASP[f.category], "category"
    return None, "none"


def report(findings: list) -> dict:
    cats = {k: {"id": k, "name": v, "open": 0, "by_severity": dict.fromkeys(SEV, 0), "findings": []} for k, v in OWASP_2021.items()}
    unmapped, top25, mapped_by = [], {}, {"cwe": 0, "category": 0}
    for f in findings:
        if f.category == "license":
            continue  # legal obligations, not a security weakness: covered by the license policies instead
        k, how = owasp_for(f)
        item = {"id": f.id, "title": f.title[:200], "severity": f.severity, "file": f.file_path, "line": f.line,
                "cwe": f.cwe or [], "risk_score": f.risk_score}
        if k:
            c = cats[k]
            c["open"] += 1
            c["by_severity"][f.severity] = c["by_severity"].get(f.severity, 0) + 1
            c["findings"].append(item)
            mapped_by[how] += 1
        else:
            unmapped.append(item)
        for cwe in f.cwe or []:
            if cwe in CWE_TOP25_2024:
                top25[cwe] = top25.get(cwe, 0) + 1
    for c in cats.values():
        c["findings"].sort(key=lambda x: -(x["risk_score"] or 0))
        c["status"] = "fail" if c["by_severity"]["critical"] or c["by_severity"]["high"] else ("warn" if c["open"] else "pass")
    return {"standard": "OWASP Top 10 (2021)", "categories": list(cats.values()),
            "cwe_top25": [{"cwe": c, "rank": CWE_TOP25_2024.index(c) + 1, "open": n} for c, n in sorted(top25.items(), key=lambda x: CWE_TOP25_2024.index(x[0]))],
            "unmapped": unmapped, "total_open": len(findings), "mapped_by": mapped_by,
            "categories_clear": sum(c["status"] == "pass" for c in cats.values())}


def to_html(rep: dict, title: str, generated: str) -> str:
    from html import escape as e
    rows = "".join(
        f"<tr><td>{e(c['id'])}</td><td>{e(c['name'])}</td><td class='{c['status']}'>{c['status'].upper()}</td><td>{c['open']}</td>"
        f"<td>{c['by_severity']['critical']}</td><td>{c['by_severity']['high']}</td><td>{c['by_severity']['medium']}</td><td>{c['by_severity']['low']}</td></tr>"
        for c in rep["categories"])
    details = "".join(
        f"<h3>{e(c['id'])} {e(c['name'])} ({c['open']})</h3><ul>" + "".join(
            f"<li><b>{e(x['severity'])}</b> {e(x['title'])} <code>{e(str(x['file'] or ''))}{':' + str(x['line']) if x['line'] else ''}</code> {e(', '.join(x['cwe']))}</li>"
            for x in c["findings"][:50]) + ("<li>…</li>" if c["open"] > 50 else "") + "</ul>"
        for c in rep["categories"] if c["open"])
    t25 = "".join(f"<li>#{x['rank']} {e(x['cwe'])}: {x['open']} open</li>" for x in rep["cwe_top25"]) or "<li>None</li>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#111}}table{{border-collapse:collapse;width:100%}}
th,td{{border-bottom:1px solid #ddd;padding:6px;text-align:left}}.fail{{color:#b00020;font-weight:700}}.warn{{color:#a15c00;font-weight:700}}.pass{{color:#0a7a3e;font-weight:700}}
code{{font-size:12px}}</style></head><body><h1>{e(title)}</h1><p>Generated {e(generated)} by Commitly from open findings. Mapping: OWASP's published CWE
lists per category, then finding type for scanners without a CWE. {rep['categories_clear']} of 10 categories have no open findings.
{len(rep['unmapped'])} findings could not be mapped and are not counted in any category.</p>
<table><tr><th>ID</th><th>Category</th><th>Status</th><th>Open</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr>{rows}</table>
<h2>CWE Top 25 (2024) present</h2><ul>{t25}</ul><h2>Findings by category</h2>{details}
<p style="color:#666">FAIL = open critical or high findings; WARN = only medium or lower; PASS = none open. This is an automated mapping to support an
assessment, not a certification.</p></body></html>"""
