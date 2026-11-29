"""The acceptance scenario: upload → scan → normalize → dedupe → risk → analysis → policies → BLOCKED
→ remediate → rescan → posture and release decision update on the dashboard.
Requires real scanners; skipped (not faked) when they are not installed."""
import importlib.util
import shutil
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("demo", Path(__file__).resolve().parents[2] / "samples" / "build_demo_zips.py")
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)

pytestmark = pytest.mark.skipif(not (shutil.which("semgrep") and shutil.which("gitleaks")),
                                reason="needs semgrep and gitleaks installed")


def test_full_secure_sdlc_workflow(client, sync_scans):
    # 1-2. upload sample, scan with available scanners
    r = client.post("/api/repositories/upload", data={"name": "workflow-shop", "internet_facing": "true", "business_criticality": "high"},
                    files={"file": ("shop.zip", demo.build(False), "application/zip")})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    scan1 = client.get(f"/api/scans?repository_id={rid}").json()["items"][0]
    assert scan1["status"] in ("completed", "partial")
    # 3-5. normalized, deduplicated findings with explainable risk
    s = scan1["summary"]
    assert s["unique_findings"] < s["raw_findings"]  # cross-scanner merge happened
    findings = client.get(f"/api/findings?repository_id={rid}&status=open&page_size=200").json()
    assert findings["total"] == s["unique_findings"]
    top = findings["items"][0]
    assert top["risk_score"] >= findings["items"][-1]["risk_score"]
    detail = client.get(f"/api/findings/{top['id']}").json()
    assert detail["priority"]["priority"] in ("P1", "P2") and any(f.get("kind") for f in detail["risk_factors"])
    # 6. analysis via fallback provider (no API key in tests), cached on repeat
    sqli = client.get(f"/api/findings?repository_id={rid}&q=python-sql-injection").json()["items"][0]
    a1 = client.post(f"/api/findings/{sqli['id']}/analyze").json()
    assert a1["provider"] == "rule_based" and "SQL injection" in a1["output"]["explanation"]
    assert client.post(f"/api/findings/{sqli['id']}/analyze").json()["id"] == a1["id"]
    # remediation: exact patch where mechanical, validated statically
    yml = client.get(f"/api/findings?repository_id={rid}&q=insecure-deserialization").json()["items"]
    patch = next(client.post(f"/api/findings/{f['id']}/remediate").json() for f in yml if f["line"] == 34)
    assert "yaml.safe_load" in patch["diff"]
    assert {v["check"]: v["result"] for v in patch["validations"]}["applies_cleanly"] == "pass"
    assert client.get(f"/api/patches/{patch['id']}/download").status_code == 200
    # 7-9. policies evaluated automatically after scan → blocked, with reasons
    repo = client.get(f"/api/repositories/{rid}").json()
    assert repo["release_status"] == "blocked" and repo["security_score"] is not None
    ev = client.get(f"/api/repositories/{rid}/release-evaluations").json()["items"][0]
    texts = " ".join(x["text"] for x in ev["reasons"] if x["type"] == "blocking")
    assert "Reject exposed secrets" in texts and "Block critical vulnerabilities" in texts
    assert ev["readiness_score"] < 40
    score_before = repo["security_score"]
    # 10-11. remediate and rescan
    r = client.post(f"/api/repositories/{rid}/upload", files={"file": ("fixed.zip", demo.build(True), "application/zip")})
    assert r.status_code == 200
    scan2 = client.get(f"/api/scans?repository_id={rid}").json()["items"][0]
    assert scan2["id"] != scan1["id"] and scan2["summary"]["auto_resolved"] > 0
    # 12. updated decision and posture are reflected
    repo = client.get(f"/api/repositories/{rid}").json()
    assert repo["release_status"] != "blocked", client.get(f"/api/repositories/{rid}/release-evaluations").json()["items"][0]["reasons"]
    assert repo["security_score"] > score_before
    assert client.get(f"/api/findings/{sqli['id']}").json()["status"] == "resolved"
    dash = client.get("/api/dashboard/overview").json()
    assert dash["status_counts"]["resolved"] > 0 and dash["average_readiness_score"] is not None
    actions = {e["action"] for e in client.get(f"/api/audit-logs?repository_id={rid}&page_size=200").json()["items"]}
    assert {"scan.completed", "finding.auto_resolved", "release.evaluated", "ai.analysis_generated", "remediation.suggested"} <= actions


def test_policy_crud_simulation_and_accept_risk(client, sync_scans):
    pols = client.get("/api/policies").json()
    assert {p["key"] for p in pols} >= {"block-critical", "no-exposed-secrets"}
    r = client.post("/api/policies", json={"key": "no-high-iac", "name": "No high IaC", "rule_type": "max_findings",
                                           "params": {"severities": ["high"], "categories": ["iac"], "max_count": 0}, "action": "warn"})
    assert r.status_code == 201
    pid = r.json()["id"]
    assert client.post("/api/policies", json={"key": "bad", "name": "Bad", "rule_type": "max_findings", "params": {"rm": 1}}).status_code == 422
    assert client.put(f"/api/policies/{pid}", json={"enabled": False}).json()["version"] == 2
    rid = client.post("/api/repositories/upload", data={"name": "sim-shop"},
                      files={"file": ("s.zip", demo.build(False), "application/zip")}).json()["id"]
    sim = client.post(f"/api/policies/{pid}/simulate", json={"repository_id": rid}).json()
    assert sim["result"] in ("fail", "pass") and "effect" in sim
    status_before = client.get(f"/api/repositories/{rid}").json()["release_status"]
    sim2 = client.post(f"/api/policies/{pid}/simulate", json={"repository_id": rid, "params": {"severities": ["info"], "max_count": 999}}).json()
    assert sim2["result"] == "pass"
    assert client.get(f"/api/repositories/{rid}").json()["release_status"] == status_before  # simulation changes nothing
    secret = client.get(f"/api/findings?repository_id={rid}&category=secret").json()["items"][0]
    assert client.patch(f"/api/findings/{secret['id']}", json={"status": "accepted"}).status_code == 422  # reason required
    assert client.patch(f"/api/findings/{secret['id']}", json={"status": "false_positive", "reason": "test fixture"}).json()["status"] == "false_positive"
