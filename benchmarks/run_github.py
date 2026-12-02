"""Scan public intentionally-vulnerable repos via Commitly's GitHub clone path. Writes github_results.json."""
import json, os, sys, tempfile, time, collections
from pathlib import Path as _P
ROOT = _P(__file__).resolve().parents[1]
OUTD = ROOT / "benchmarks" / "out"
OUTD.mkdir(exist_ok=True)
tmp = tempfile.mkdtemp()
os.environ["SF_DATABASE_URL"] = f"sqlite:///{tmp}/bench.db"; os.environ["SF_DATA_DIR"] = f"{tmp}/data"
sys.path.insert(0, str(ROOT / "backend"))
from fastapi.testclient import TestClient
from app.main import app
from app.engine import orchestrator
orchestrator.enqueue = orchestrator.run_scan_safely
from app.database import SessionLocal
from app import models
TARGETS = [("Vulnerable-Flask-App", "https://github.com/we45/Vulnerable-Flask-App", sys.argv[1]),
           ("pygoat", "https://github.com/adeyosemanputra/pygoat", sys.argv[2])]
out = {}
with TestClient(app) as c:
    for name, url, br in TARGETS:
        t = time.perf_counter()
        r = c.post("/api/repositories", json={"name": name, "url": url, "default_branch": br, "internet_facing": True, "business_criticality": "high"})
        assert r.status_code == 201, r.text
        rid = r.json()["id"]
        if not c.get(f"/api/scans?repository_id={rid}").json()["items"]:
            c.post(f"/api/repositories/{rid}/scan")
        wall = time.perf_counter() - t
        s = c.get(f"/api/scans?repository_id={rid}").json()["items"][0]
        with SessionLocal() as db:
            ex = [{"scanner": e.scanner, "status": e.status, "duration_ms": e.duration_ms, "count": e.findings_count, "error": (e.error or "")[:200]}
                  for e in db.get(models.ScanJob, s["id"]).executions]
        fs, page = [], 1
        while True:
            items = c.get(f"/api/findings?repository_id={rid}&page_size=200&page={page}").json()
            fs += items["items"]; page += 1
            if len(fs) >= items["total"] or not items["items"]: break
        repo = c.get(f"/api/repositories/{rid}").json()
        out[name] = {"wall_s": round(wall, 2), "status": s["status"], "error": s.get("error"), "commit": s.get("commit_sha"), "summary": {k: v for k, v in (s["summary"] or {}).items() if k != "artifacts"},
                     "executions": ex, "total_findings": items["total"],
                     "by_category": collections.Counter(f["category"] for f in fs), "by_severity": collections.Counter(f["severity"] for f in fs),
                     "multi_scanner": sum(len(f["scanners"]) > 1 for f in fs), "by_risk": collections.Counter(f["risk_category"] for f in fs),
                     "release_status": repo["release_status"], "security_score": repo["security_score"],
                     "sast_rules": collections.Counter(f["rule_id"].split(".")[-1] for f in fs if f["category"] == "sast").most_common(15)}
json.dump(out, open(OUTD / "public_repos.json", "w"), indent=1, default=str)
print(json.dumps(out, indent=1, default=str)[:6000])
