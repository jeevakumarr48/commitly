"""Pre-scan the public demo at image build time: `python -m app.demo_seed`.

For small free hosts (Render free: 512 MB) that cannot run five scanners at request time. The real scanners run
here, during the image build, on the labeled sample: its full scan and the sample pull request. The database and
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
        print(f"Commitly demo seeded: release {repo['release_status']}, sample PR gate {gate.get('result')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
