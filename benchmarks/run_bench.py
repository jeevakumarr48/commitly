"""Commitly benchmark: real scanners, fresh DB, measured timings. Writes results.json."""
import json, os, sys, tempfile, time, statistics, collections
from pathlib import Path as _P
ROOT = _P(__file__).resolve().parents[1]
OUTD = ROOT / "benchmarks" / "out"
OUTD.mkdir(exist_ok=True)
tmp = tempfile.mkdtemp()
os.environ["SF_DATABASE_URL"] = f"sqlite:///{tmp}/bench.db"
os.environ["SF_DATA_DIR"] = f"{tmp}/data"
sys.path.insert(0, str(ROOT / "backend"))
import importlib.util
spec = importlib.util.spec_from_file_location("demo", str(ROOT / "samples" / "build_demo_zips.py"))
demo = importlib.util.module_from_spec(spec); spec.loader.exec_module(demo)
from fastapi.testclient import TestClient
from app.main import app
from app.engine import orchestrator
orchestrator.enqueue = orchestrator.run_scan_safely
TIMES = collections.defaultdict(list)
def timed(name, fn):
    def w(*a, **k):
        t = time.perf_counter()
        try: return fn(*a, **k)
        finally: TIMES[name].append(round(time.perf_counter() - t, 3))
    return w
from app.engine import ingest, post_scan
from app import scanners as _sc
_orig_get = _sc.get_adapters
def _get():
    ads = _orig_get()
    for a in ads: a.run = timed("adapter_run:" + a.name, a.run)
    return ads
orchestrator.get_adapters = _get
ingest.persist = timed("ingest.persist", ingest.persist)
post_scan.run = timed("post_scan.run", post_scan.run)
from app.database import SessionLocal
from app import models

def scan_detail(scan_id):
    with SessionLocal() as db:
        ex = db.query(models.ScannerExecution).filter_by(scan_id=scan_id).all()
        return [{"scanner": e.scanner, "version": e.scanner_version, "status": e.status, "duration_ms": e.duration_ms} for e in ex]

def findings(rid, client):
    out, page = [], 1
    while True:
        r = client.get(f"/api/findings?repository_id={rid}&page_size=200&page={page}").json()
        out += r["items"]
        if len(out) >= r["total"]: return out
        page += 1

res = {}
with TestClient(app) as c:
    t = time.perf_counter()
    r = c.post("/api/repositories/upload", data={"name": "vulnerable-shop", "internet_facing": "true", "business_criticality": "high"},
               files={"file": ("shop.zip", demo.build(False), "application/zip")})
    res["first_scan_wall_s"] = round(time.perf_counter() - t, 2)
    rid = r.json()["id"]
    s1 = c.get(f"/api/scans?repository_id={rid}").json()["items"][0]
    res["scan1_summary"] = s1["summary"]; res["scan1_exec"] = scan_detail(s1["id"])
    f1 = findings(rid, c)
    res["scan1_findings"] = [{k: f.get(k) for k in ("rule_id","title","category","severity","scanners","file_path","line","risk_score","risk_category","status")} for f in f1]
    res["repo_after_scan1"] = {k: v for k, v in c.get(f"/api/repositories/{rid}").json().items() if k in ("release_status","security_score")}
    ev = c.get(f"/api/repositories/{rid}/release-evaluations").json()["items"][0]
    res["eval1"] = {"status": ev["status"], "readiness_score": ev["readiness_score"], "reasons": ev["reasons"]}
    t = time.perf_counter()
    c.post("/api/repositories/upload", data={"name": "vulnerable-shop-2"}, files={"file": ("shop.zip", demo.build(False), "application/zip")})
    res["second_cold_scan_wall_s"] = round(time.perf_counter() - t, 2)
    # AI fallback latency + patch validation
    lat, patches = [], []
    for f in [x for x in f1 if x["category"] == "sast"]:
        t = time.perf_counter(); a = c.post(f"/api/findings/{f['id']}/analyze"); lat.append(time.perf_counter() - t)
        p = c.post(f"/api/findings/{f['id']}/remediate")
        if p.status_code == 200 or p.status_code == 201:
            pj = p.json(); patches.append({"rule": f["rule_id"], "has_diff": bool(pj.get("diff")), "validations": {v["check"]: v["result"] for v in pj.get("validations", [])}})
    res["analysis_latency_ms"] = {"n": len(lat), "median": round(statistics.median(lat)*1000, 1), "max": round(max(lat)*1000, 1)}
    res["patches"] = patches
    # incremental: rescan unchanged
    times = []
    for _ in range(3):
        t = time.perf_counter(); c.post(f"/api/repositories/{rid}/upload", files={"file": ("shop.zip", demo.build(False), "application/zip")})
        times.append(time.perf_counter() - t)
    res["unchanged_rescan_wall_s"] = [round(x, 3) for x in times]
    res["unchanged_rescan_summary"] = c.get(f"/api/scans?repository_id={rid}").json()["items"][0]["summary"]
    # fixed
    t = time.perf_counter()
    c.post(f"/api/repositories/{rid}/upload", files={"file": ("fixed.zip", demo.build(True), "application/zip")})
    res["fixed_scan_wall_s"] = round(time.perf_counter() - t, 2)
    s3 = c.get(f"/api/scans?repository_id={rid}").json()["items"][0]
    res["scan_fixed_summary"] = s3["summary"]; res["scan_fixed_exec"] = scan_detail(s3["id"])
    fo = [f for f in findings(rid, c) if f["status"] == "open"]
    res["fixed_by_severity"] = collections.Counter(f["severity"] for f in fo)
    res["fixed_by_category"] = collections.Counter(f["category"] for f in fo)
    res["fixed_open"] = [{k: f.get(k) for k in ("rule_id","category","severity","file_path","line","risk_score")} for f in fo]
    res["repo_after_fix"] = {k: v for k, v in c.get(f"/api/repositories/{rid}").json().items() if k in ("release_status","security_score")}
    ev = c.get(f"/api/repositories/{rid}/release-evaluations").json()["items"][0]
    res["eval_fixed"] = {"status": ev["status"], "readiness_score": ev["readiness_score"], "reasons": ev["reasons"]}
res["stage_times_s"] = TIMES
json.dump(res, open(OUTD / "vulnerable_shop.json", "w"), indent=1, default=str)
print("ok")
