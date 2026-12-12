"""Auto-fix effectiveness: for each project, scan it, build the auto-fix change set, then verify the change set
with a real differential rescan (the same PR gate users see). Reports findings cleared and introduced.
Runs in-process against a throwaway database. Needs git for pygoat. Writes out/autofix.json."""
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
tmp = Path(tempfile.mkdtemp())
os.environ.update(SF_DATABASE_URL=f"sqlite:///{tmp}/b.db", SF_DATA_DIR=str(tmp / "data"), SF_TRIVY_OFFLINE="true")
sys.path.insert(0, str(ROOT / "backend"))
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.engine import orchestrator  # noqa: E402
from app.models import Repository  # noqa: E402
orchestrator.enqueue = orchestrator.run_scan_safely  # run inline

spec = importlib.util.spec_from_file_location("d", ROOT / "samples" / "build_demo_zips.py"); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
projects = [("vulnerable-shop (sample)", d.export(tmp / "v"))]
if os.environ.get("SKIP_PYGOAT") != "1":
    pg = tmp / "pygoat"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/adeyosemanputra/pygoat", str(pg)], check=True)
    shutil.rmtree(pg / ".git")
    projects.append(("pygoat (OWASP)", pg))

res = []
with TestClient(app) as c:
    for name, src in projects:
        ws = tmp / "ws" / name.split()[0]
        shutil.copytree(src, ws)
        with SessionLocal() as db:
            repo = Repository(name=name, source_type="zip", workspace_path=str(ws)); db.add(repo); db.commit(); rid = repo.id
        c.post(f"/api/repositories/{rid}/scan")
        open_before = c.get("/api/findings", params={"repository_id": rid, "status": "open", "page_size": 1}).json()["total"]
        t = time.perf_counter(); fx = c.get(f"/api/repositories/{rid}/autofix").json(); build_ms = (time.perf_counter() - t) * 1000
        v = c.post(f"/api/repositories/{rid}/autofix/verify").json()
        if "scan_id" not in v: print(name, open_before, v, c.get("/api/scans", params={"repository_id": rid}).json()["items"][0]); continue
        s = c.get(f"/api/scans/{v['scan_id']}").json()["summary"]
        row = {"project": name, "open_findings": open_before, "fix_items": len(fx["items"]),
               "dependency_bumps": sum(i["kind"] == "dependency" for i in fx["items"]), "code_fixes": sum(i["kind"] == "code" for i in fx["items"]),
               "files_changed": len(fx["files_changed"]), "targeted_findings": fx["fixes_findings"],
               "targeted_awaiting_npm_install": sum(len(i["finding_ids"]) for i in fx["items"] if "npm install" in (i["note"] or "")), "manual_items": len(fx["manual"]),
               "verified_fixed": s["fixed"], "verified_introduced": s["introduced"], "gate": s["pr_gate"]["result"],
               "build_ms": round(build_ms, 1), "verify_scope": s.get("scope", {}).get("mode")}
        row["introduced_items"] = [{k: x.get(k) for k in ("rule_id", "file", "line", "severity", "title")} for x in s.get("introduced_items", [])]
        res.append(row); print(json.dumps(row))
json.dump(res, open(OUT / "autofix.json", "w"), indent=1)
