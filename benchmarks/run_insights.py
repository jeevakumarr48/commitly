"""Reachability, OWASP mapping and pre-commit speed on real projects.

For each project: scan it, then report how import-level reachability splits dependency findings and how
many leave the critical/high risk bands, how open findings map to the OWASP Top 10, and how long the
pre-commit hook takes on the project's files staged as one commit. Writes out/insights.json."""
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
tmp = Path(tempfile.mkdtemp())
os.environ.update(SF_DATABASE_URL=f"sqlite:///{tmp}/b.db", SF_DATA_DIR=str(tmp / "data"), SF_TRIVY_OFFLINE="true")
sys.path.insert(0, str(ROOT / "backend"))
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402
from app.main import app  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.engine import orchestrator, risk  # noqa: E402
from app.models import Finding, Repository  # noqa: E402
from app import precommit  # noqa: E402
orchestrator.enqueue = orchestrator.run_scan_safely

spec = importlib.util.spec_from_file_location("d", ROOT / "samples" / "build_demo_zips.py"); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
projects = [("vulnerable-shop (sample)", d.export(tmp / "v"))]
if os.environ.get("SKIP_PYGOAT") != "1":
    pg = tmp / "pygoat"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/adeyosemanputra/pygoat", str(pg)], check=True)
    shutil.rmtree(pg / ".git")
    projects.append(("pygoat (OWASP)", pg))

def bands(rows):
    return sum(f.risk_category in ("critical", "high") for f in rows)

res = []
with TestClient(app) as c:
    for name, src in projects:
        ws = tmp / "ws" / name.split()[0]
        shutil.copytree(src, ws)
        with SessionLocal() as db:
            repo = Repository(name=name, source_type="zip", workspace_path=str(ws)); db.add(repo); db.commit(); rid = repo.id
        c.post(f"/api/repositories/{rid}/scan")
        with SessionLocal() as db:
            repo = db.get(Repository, rid)
            deps = db.scalars(select(Finding).where(Finding.repository_id == rid, Finding.status == "open", Finding.category == "dependency")).all()
            with_reach = {f.id: (f.risk_category, f.risk_score) for f in deps}
            # Same scoring without the reachability index, for comparison.
            without = {f.id: risk.score_finding(f, repo, index=None)[:2] for f in deps}
            from app.schemas import FindingOut
            items = [FindingOut.model_validate(f).model_dump() for f in deps]
            imported = sorted({f"{i['package_name']}" for i in items if i["reachability"] == "imported"})
        split = {k: sum(i["reachability"] == k for i in items) for k in ("imported", "not_imported", "unknown")}
        before = sum(v[1] in ("critical", "high") for v in without.values())
        after = sum(v[0] in ("critical", "high") for v in with_reach.values())
        rep = c.get("/api/compliance/owasp", params={"repository_id": rid}).json()
        # Pre-commit: the whole project staged as one commit.
        g = tmp / "git" / name.split()[0]
        shutil.copytree(src, g)
        subprocess.run(["git", "init", "-q"], cwd=g, check=True); subprocess.run(["git", "add", "-A"], cwd=g, check=True)
        n_staged = len(precommit.staged_files(g))
        t = time.perf_counter()
        import io
        buf = io.StringIO(); code = precommit.check(g, buf)
        pc_s = time.perf_counter() - t
        blocked = buf.getvalue().split(" issue(s)")[0].rsplit(" ", 1)[-1] if code == 1 else "0"
        row = {"project": name, "open_dependency_findings": len(deps), "reachability": split, "imported_packages": imported[:15],
               "dep_critical_high_without_reachability": before, "dep_critical_high_with_reachability": after,
               "owasp_failing": [x["id"] for x in rep["categories"] if x["status"] == "fail"], "owasp_clear": rep["categories_clear"],
               "owasp_mapped": rep["mapped_by"], "owasp_unmapped": len(rep["unmapped"]), "cwe_top25": [x["cwe"] for x in rep["cwe_top25"]],
               "precommit_staged_files": n_staged, "precommit_s": round(pc_s, 1), "precommit_exit": code, "precommit_blockers": int(blocked)}
        res.append(row); print(json.dumps(row))
json.dump(res, open(OUT / "insights.json", "w"), indent=1)
