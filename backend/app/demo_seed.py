"""Pre-scan the public demo at image build time: `python -m app.demo_seed`.

For small free hosts (Render free: 512 MB) that cannot run five scanners at request time. The real scanners run
here, during the image build, on the labeled samples: the sample's full scan, its sample pull request, a rescan after
its pre-written fixes, and a second sample that shows the license gate. The database and
artifacts are baked into the image, and SF_DEMO_LIVE_SCANS=false turns off scan-triggering endpoints at runtime."""
import os

os.environ["SF_PUBLIC_DEMO"] = "true"


def main() -> int:
    from fastapi.testclient import TestClient

    from .engine import orchestrator
    from .main import app
    orchestrator.enqueue = orchestrator.run_scan_safely  # run inline so the build waits for real results
    with TestClient(app) as c:  # lifespan loads and scans the sample
        repo = next(r for r in c.get("/api/repositories").json()["items"] if r["is_demo"])
        if repo["release_status"] is None:
            raise SystemExit("sample scan did not complete")
        pr = c.post(f"/api/demo/sample-repository/{repo['id']}/pull-request")
        gate = c.get(f"/api/scans/{pr.json()['scan_id']}").json()["summary"].get("pr_gate", {})
        # The team then ships the sample's pre-written fixes and rescans: a real second scan, so trends, fixed counts
        # and time-to-fix show actual data.
        c.post(f"/api/demo/sample-repository/{repo['id']}/apply-fixes")
        repo = c.get(f"/api/repositories/{repo['id']}").json()
        hist = c.post(f"/api/repositories/{repo['id']}/history-secrets")  # runs inline in the TestClient
        hist = c.get(f"/api/repositories/{repo['id']}/history-secrets").json()["latest"] if hist.status_code == 202 else None
        lic = _seed_license_sample()
        print(f"Commitly demo seeded: release {repo['release_status']}, sample PR gate {gate.get('result')}, "
              f"license sample release {lic}, history secrets "
              f"{(hist or {}).get('status')} ({(hist or {}).get('deleted_in_history')} deleted but leaked)")
    return 0


def _seed_license_sample() -> str | None:
    """Second labeled sample: the sample's web front end plus two real npm packages with the licenses their registry
    pages declare (ckeditor5 41.0.0: GPL-2.0-or-later; ag-grid-enterprise 31.0.0: "Commercial"), to show the license gate."""
    import json
    import shutil

    from .api.demo import _builder
    from .database import SessionLocal
    from .engine import orchestrator
    from .models import Repository, ScanJob
    from .workspace import extract_zip, repo_workspace
    with SessionLocal() as db:
        repo = Repository(name="storefront-web (sample, license check)", source_type="zip", business_criticality="medium",
                          is_demo=True)
        db.add(repo)
        db.flush()
        tmp, full = repo_workspace(repo.id).with_suffix(".zip"), repo_workspace(f"{repo.id}full")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_bytes(_builder().build(False))
        extract_zip(tmp, full)
        tmp.unlink()
        web = next(full.rglob("package-lock.json")).parent
        ws = repo_workspace(repo.id)
        shutil.copytree(web, ws / "web", dirs_exist_ok=True)
        shutil.rmtree(full)
        lock_p, pkg_p = ws / "web" / "package-lock.json", ws / "web" / "package.json"
        lock, pkg = json.loads(lock_p.read_text()), json.loads(pkg_p.read_text())
        for name, ver, lic in (("ckeditor5", "41.0.0", "GPL-2.0-or-later"), ("ag-grid-enterprise", "31.0.0", "Commercial")):
            lock["packages"][""]["dependencies"][name] = ver
            pkg["dependencies"][name] = ver
            lock["packages"][f"node_modules/{name}"] = {"version": ver, "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{ver}.tgz",
                                                        "license": lic}
        lock_p.write_text(json.dumps(lock, indent=2))
        pkg_p.write_text(json.dumps(pkg, indent=2))
        repo.workspace_path = str(ws)
        scan = ScanJob(repository_id=repo.id, trigger="manual", summary={})
        db.add(scan)
        db.commit()
        rid, sid = repo.id, scan.id
    orchestrator.run_scan(sid)
    with SessionLocal() as db:
        return db.get(Repository, rid).release_status


if __name__ == "__main__":
    raise SystemExit(main())
