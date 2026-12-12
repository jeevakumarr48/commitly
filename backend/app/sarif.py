"""SARIF 2.1.0 export, so Commitly results show up in GitHub code scanning and IDE SARIF viewers."""
from __future__ import annotations

from .models import Finding

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(findings: list[Finding], version: str = "0.2.0") -> dict:
    rules, results, index = [], [], {}
    for f in findings:
        rid = f"{f.category}/{f.rule_id}"[:255]
        if rid not in index:
            index[rid] = len(rules)
            rules.append({"id": rid, "name": f.rule_id[:200], "shortDescription": {"text": f.title[:200]},
                          "properties": {"tags": ["security", f.category, *(f.cwe or [])],
                                         "security-severity": SECURITY_SEVERITY.get(f.severity, "5.0")}})
        loc = {"physicalLocation": {"artifactLocation": {"uri": (f.file_path or "unknown").replace("\\", "/")}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line, **({"endLine": f.end_line} if f.end_line else {})}
        msg = f.title if not f.package_name else f"{f.title} (fix: {f.fixed_version or 'no fixed version yet'})"
        results.append({"ruleId": rid, "ruleIndex": index[rid], "level": LEVEL.get(f.severity, "warning"),
                        "message": {"text": msg[:1000]}, "locations": [loc],
                        "partialFingerprints": {"commitly/v1": f.fingerprint},
                        "properties": {"risk_score": f.risk_score, "risk_category": f.risk_category, "scanners": f.scanners}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Commitly", "version": version, "informationUri": "https://github.com/",
                                          "rules": rules}}, "results": results}]}
