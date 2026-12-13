"""Live test of the optional Claude path (needs a real key; nothing is mocked).

    cd backend
    SF_ANTHROPIC_API_KEY=sk-ant-...  python ../benchmarks/run_ai_live.py

Scans the sample, then asks Claude to analyze and to suggest a patch for every SAST finding, and the same
findings with the offline rule-based analyst for comparison. For each answer it records which provider
actually answered (a refusal, truncation or invalid JSON falls back to the rule engine and is counted),
latency, whether the output passed schema validation, and Commitly's own patch checks (applies cleanly,
syntax). Writes out/ai_live.json. Costs a few cents of API usage. The key is read from the environment
and never written to the output."""
import importlib.util, json, os, shutil, statistics, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
if not os.environ.get("SF_ANTHROPIC_API_KEY"):
    sys.exit("Set SF_ANTHROPIC_API_KEY first. This benchmark only measures the real API.")
tmp = Path(tempfile.mkdtemp())
os.environ.update(SF_DATABASE_URL=f"sqlite:///{tmp}/a.db", SF_DATA_DIR=str(tmp / "data"))
sys.path.insert(0, str(ROOT / "backend"))
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.engine import orchestrator  # noqa: E402
orchestrator.enqueue = orchestrator.run_scan_safely

def run(c, fid, provider):
    t = time.perf_counter(); a = c.post(f"/api/findings/{fid}/analyze", json={"provider": provider}); ta = time.perf_counter() - t
    t = time.perf_counter(); p = c.post(f"/api/findings/{fid}/remediate", json={"provider": provider}); tp = time.perf_counter() - t
    aj, pj = a.json() if a.status_code == 200 else {}, p.json() if p.status_code == 200 else {}
    return {"analysis_status": a.status_code, "analysis_provider": aj.get("provider"), "analysis_model": aj.get("model"),
            "analysis_confidence": aj.get("confidence"), "analysis_s": round(ta, 2),
            "explanation_chars": len((aj.get("output") or {}).get("explanation", "")),
            "patch_status": p.status_code, "patch_provider": pj.get("provider"), "has_diff": bool(pj.get("diff")),
            "patch_confidence": pj.get("confidence"), "patch_s": round(tp, 2),
            "validations": {v["check"]: v["result"] for v in pj.get("validations", [])}}

with TestClient(app) as c:
    rid = c.post("/api/demo/sample-repository").json()["id"]
    sast = [f for f in c.get("/api/findings", params={"repository_id": rid, "category": "sast", "page_size": 100}).json()["items"]]
    rows = []
    for f in sast:
        row = {"rule": f["rule_id"], "title": f["title"][:80], "severity": f["severity"],
               "claude": run(c, f["id"], "claude"), "rule_based": run(c, f["id"], "rule_based")}
        rows.append(row); print(json.dumps({"rule": row["rule"], "claude_provider": row["claude"]["analysis_provider"],
                                            "claude_patch": row["claude"]["has_diff"], "rule_patch": row["rule_based"]["has_diff"]}))

def summ(k):
    xs = [r[k] for r in rows]
    answered = [x for x in xs if x["analysis_provider"] == k.replace("rule_based", "rule_based")]
    lat = [x["analysis_s"] for x in xs]
    diffs = [x for x in xs if x["has_diff"]]
    clean = [x for x in diffs if all(v in ("pass", "passed", "ok", "skipped") for v in x["validations"].values())]
    return {"findings": len(xs), "answered_by_provider": len(answered), "fell_back": len(xs) - len(answered),
            "analysis_latency_s_median": round(statistics.median(lat), 2) if lat else None,
            "analysis_latency_s_max": max(lat) if lat else None, "patches": len(diffs), "patches_passing_all_checks": len(clean)}

out = {"model": get_settings().anthropic_model, "effort": get_settings().anthropic_effort, "date": time.strftime("%Y-%m-%d"),
       "summary": {"claude": summ("claude"), "rule_based": summ("rule_based")}, "rows": rows}
json.dump(out, open(OUT / "ai_live.json", "w"), indent=1)
print(json.dumps(out["summary"], indent=1))
