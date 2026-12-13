"""License compliance on real projects: evidence coverage offline vs. with registry lookup, risky packages found,
and the license policies' effect on the release decision. Third project: the sample with two real packages added to
its npm lockfile with their published licenses (ckeditor5 41.0.0 GPL-2.0-or-later, ag-grid-enterprise 31.0.0
"Commercial"), to show a block. Needs network for the lookup runs (pypi.org, registry.npmjs.org). Writes out/licenses.json."""
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
tmp = Path(tempfile.mkdtemp())
os.environ.update(SF_DATABASE_URL=f"sqlite:///{tmp}/b.db", SF_DATA_DIR=str(tmp / "data"), SF_TRIVY_OFFLINE="true")
sys.path.insert(0, str(ROOT / "backend"))
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.engine import licenses, orchestrator  # noqa: E402
from app.models import Repository, ScanJob  # noqa: E402

spec = importlib.util.spec_from_file_location("d", ROOT / "samples" / "build_demo_zips.py"); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
sample = d.export(tmp / "v")
risky = tmp / "risky"; shutil.copytree(sample, risky)
lock = json.loads((risky / "web" / "package-lock.json").read_text())
for n, v, lic in (("ckeditor5", "41.0.0", "GPL-2.0-or-later"), ("ag-grid-enterprise", "31.0.0", "Commercial")):
    lock["packages"][""]["dependencies"][n] = v
    lock["packages"][f"node_modules/{n}"] = {"version": v, "resolved": f"https://registry.npmjs.org/{n}/-/{n}-{v}.tgz", "license": lic}
(risky / "web" / "package-lock.json").write_text(json.dumps(lock, indent=2))
projects = [("vulnerable-shop (sample)", sample), ("sample + GPL and commercial packages", risky)]
if os.environ.get("SKIP_PYGOAT") != "1":
    pg = tmp / "pygoat"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/adeyosemanputra/pygoat", str(pg)], check=True)
    shutil.rmtree(pg / ".git")
    projects.append(("pygoat (OWASP)", pg))

lookup_s = {}
_orig = licenses.lookup_many
def timed(pk, **kw):
    t = time.perf_counter(); r = _orig(pk, **kw); lookup_s["last"] = time.perf_counter() - t; return r
licenses.lookup_many = timed

def run(c, name, src, lookup):
    get_settings().license_lookup = lookup
    lookup_s["last"] = 0.0
    ws = tmp / "ws" / f"{name.split()[0]}-{lookup}"
    shutil.copytree(src, ws)
    with SessionLocal() as db:
        repo = Repository(name=f"{name} {lookup}", source_type="zip", workspace_path=str(ws)); db.add(repo); db.flush()
        scan = ScanJob(repository_id=repo.id, trigger="manual", summary={}); db.add(scan); db.commit(); rid, sid = repo.id, scan.id
    orchestrator.run_scan(sid)
    rep = c.get(f"/api/repositories/{rid}/licenses").json()

    with SessionLocal() as db:
        from sqlalchemy import select
        from app.models import ReleaseEvaluation
        e = db.scalar(select(ReleaseEvaluation).where(ReleaseEvaluation.repository_id == rid).order_by(ReleaseEvaluation.created_at.desc()))
        reasons = [r["text"] for r in e.reasons if "license" in r["text"].lower()]
    return {"packages": rep["total"], "with_evidence": rep["with_evidence"], "coverage_pct": rep["coverage"],
            "registry_filled": rep["registry_filled"], "lookup_seconds": round(lookup_s["last"], 2),
            "by_category": {k: v for k, v in rep["by_category"].items() if v}, "risky": [f"{p['name']} {p['version']} ({p['license']}, {p['category']})"
            for p in rep["packages"] if p["severity"]], "release_license_reasons": reasons}

res = []
with TestClient(app) as c:
    for name, src in projects:
        res.append({"project": name, "offline": run(c, name, src, False), "registry_lookup": run(c, name, src, True)})
        print(json.dumps(res[-1], indent=1))
(OUT / "licenses.json").write_text(json.dumps(res, indent=2))
