"""Incremental PR scans, one-click auto-fix and security trends."""
import base64
import io
import json
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.config import get_settings
from app.database import SessionLocal
from app.engine import autofix, incremental
from app.models import Finding, Repository, ScanJob

HAS = shutil.which("semgrep") and shutil.which("gitleaks")
needs_scanners = pytest.mark.skipif(not HAS, reason="needs semgrep and gitleaks installed")


# ---------- incremental plan
def test_incremental_plan_scopes_scanners(tmp_path):
    base, head = tmp_path / "b", tmp_path / "h"
    for d in (base, head):
        (d / "src").mkdir(parents=True)
        (d / "src" / "a.py").write_text("x = 1\n")
        (d / "requirements.txt").write_text("flask==3.0.0\n")
    (base / "old.py").write_text("gone\n")
    (head / "src" / "a.py").write_text("x = 2\n")
    (head / "src" / "new.py").write_text("y = 1\n")
    plan = incremental.build_plan(base, head, tmp_path / "delta", ["semgrep", "gitleaks", "checkov", "trivy", "syft"])
    assert plan.changed == ["src/a.py", "src/new.py"] and plan.deleted == ["old.py"]
    assert sorted(p.relative_to(tmp_path / "delta").as_posix() for p in (tmp_path / "delta").rglob("*.py")) == plan.changed
    assert plan.targets["semgrep"] == tmp_path / "delta" and plan.targets["trivy"] is None and plan.targets["checkov"] is None
    assert plan.in_scope("src/a.py", "sast") and plan.in_scope("old.py", "sast") and not plan.in_scope("src/b.py", "sast")
    assert not plan.in_scope("requirements.txt", "dependency")  # trivy did not run, so its findings can't be "fixed"
    (head / "requirements.txt").write_text("flask==3.1.0\n")
    plan = incremental.build_plan(base, head, tmp_path / "delta", ["trivy", "checkov"])
    assert plan.targets["trivy"] == head and plan.summary()["skipped_scanners"] == ["checkov"]


# ---------- auto-fix primitives
@pytest.mark.parametrize("installed,fixed,want", [
    ("5.3", ["5.4", "5.3.1"], "5.4"),              # must clear both advisories
    ("4.17.15", ["4.17.21", "4.17.19"], "4.17.21"),  # max over advisories
    ("0.12.2", ["1.0", "2.2.5, 3.0.3"], "2.2.5"),   # several release lines: lowest above installed
    ("1.0.0", ["", "1.2.0"], None),                 # one advisory has no fix: no bump
    ("not-a-version", ["1.0"], None),
])
def test_target_version(installed, fixed, want):
    assert autofix.target_version(installed, fixed) == want


def test_apply_dependency_and_code():
    req = "Flask==0.12.2  # web\nflask-cors==3.0.0\n"
    assert autofix.apply_dependency(req, "requirements.txt", "flask", "0.12.2", "2.2.5") == "Flask==2.2.5  # web\nflask-cors==3.0.0\n"
    pj = '{"dependencies": {"lodash": "^4.17.15", "lodash.merge": "4.6.0"}}'
    assert autofix.apply_dependency(pj, "web/package.json", "lodash", "4.17.15", "4.17.21") == pj.replace("^4.17.15", "^4.17.21")
    assert autofix.apply_dependency(req, "requirements.txt", "requests", "1.0", "2.0") is None  # not pinned here
    assert autofix.apply_dependency(req, "Pipfile.lock", "flask", "0.12.2", "2.2.5") is None
    src = "a\r\ncfg = yaml.load(x)\r\n"
    assert autofix.apply_code(src, 2, "cfg = yaml.load(x)", "cfg = yaml.safe_load(x)") == "a\r\ncfg = yaml.safe_load(x)\r\n"
    assert autofix.apply_code(src, 2, "something else", "z") is None  # stale scan: refuse
    assert autofix.apply_code(src, 9, None, "z") is None


def _repo_with_findings(tmp_path, url=None):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("import yaml\ncfg = yaml.load(data)\nTOKEN = 'x'\n")
    (ws / "requirements.txt").write_text("pyyaml==5.3\nrequests==2.31.0\n")
    with SessionLocal() as db:
        repo = Repository(name=f"af-{tmp_path.name}", source_type="github" if url else "zip", url=url, workspace_path=str(ws))
        db.add(repo)
        db.flush()
        common = dict(repository_id=repo.id, scanners=["x"], status="open")
        db.add_all([
            Finding(**common, fingerprint=uuid.uuid4().hex, rule_id="python.lang.security.deserialization.avoid-pyyaml-load", category="sast", severity="high",
                    title="yaml.load", file_path="app.py", line=2, cwe=["CWE-502"]),
            Finding(**common, fingerprint=uuid.uuid4().hex, rule_id="CVE-2020-1747", category="dependency", severity="critical", title="pyyaml",
                    file_path="requirements.txt", package_name="pyyaml", package_version="5.3", fixed_version="5.3.1"),
            Finding(**common, fingerprint=uuid.uuid4().hex, rule_id="CVE-2020-14343", category="dependency", severity="critical", title="pyyaml",
                    file_path="requirements.txt", package_name="pyyaml", package_version="5.3", fixed_version="5.4"),
            Finding(**common, fingerprint=uuid.uuid4().hex, rule_id="generic-api-key", category="secret", severity="high", title="Secret", file_path="app.py", line=3),
        ])
        db.commit()
        return repo.id, ws


def test_autofix_preview_patch_and_secret_never_touched(client, tmp_path):
    rid, ws = _repo_with_findings(tmp_path)
    p = client.get(f"/api/repositories/{rid}/autofix").json()
    titles = [i["title"] for i in p["items"]]
    assert "Upgrade pyyaml 5.3 → 5.4" in titles and len(p["items"]) == 2 and p["fixes_findings"] == 3
    assert any(m["reason"].startswith("Rotate") for m in p["manual"])
    assert "+pyyaml==5.4" in p["diff"] and "+cfg = yaml.safe_load(data)" in p["diff"] and "-TOKEN" not in p["diff"] and "+TOKEN" not in p["diff"]
    assert p["can_open_pr"] is False and "SF_GITHUB_TOKEN" in p["pr_unavailable_reason"]
    r = client.get(f"/api/repositories/{rid}/autofix.patch")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and r.text == p["diff"]
    assert (ws / "app.py").read_text().count("yaml.load(") == 1  # preview never edits the source
    assert client.post(f"/api/repositories/{rid}/autofix/pull-request").status_code == 409


class FakeGitHub:
    def __init__(self, files):
        self.files, self.calls = files, []

    def __call__(self, req, timeout=None):
        method, url = req.get_method(), req.full_url
        body = json.loads(req.data) if req.data else None
        self.calls.append((method, url.split("/repos/o/r")[1], body))
        assert req.headers["Authorization"] == "Bearer test-token" and url.startswith("https://api.github.com/repos/o/r/")
        path = url.split("/repos/o/r")[1]
        if path.startswith("/git/ref/heads/"):
            out = {"object": {"sha": "a" * 40}}
        elif path.startswith("/contents/") and method == "GET":
            rel = path[len("/contents/"):].split("?")[0]
            out = {"sha": "blob-" + rel, "content": base64.b64encode(self.files[rel].encode()).decode()}
        elif path == "/pulls":
            out = {"html_url": "https://github.com/o/r/pull/7", "number": 7}
        else:
            out = {}
        r = io.BytesIO(json.dumps(out).encode())
        r.status = 201
        r.__enter__ = lambda *a: r
        return _Ctx(r)


class _Ctx:
    def __init__(self, r):
        self.r = r

    def __enter__(self):
        return self.r

    def __exit__(self, *a):
        return False


def test_autofix_opens_pull_request_without_merging(client, tmp_path, monkeypatch):
    rid, ws = _repo_with_findings(tmp_path, url=f"https://github.com/o/r")
    monkeypatch.setattr(get_settings(), "github_token", "test-token")
    fake = FakeGitHub({"app.py": (ws / "app.py").read_text(), "requirements.txt": "pyyaml==5.3\nchanged upstream\n"})
    from app.api import autofix as api
    monkeypatch.setattr(api, "_opener", lambda: fake)
    assert client.get(f"/api/repositories/{rid}/autofix").json()["can_open_pr"] is True
    r = client.post(f"/api/repositories/{rid}/autofix/pull-request")
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["url"].endswith("/pull/7") and out["branch"].startswith("commitly/autofix-")
    assert out["files"] == ["app.py"]  # requirements.txt moved on upstream: skipped, never clobbered
    methods = [(m, p.split("?")[0]) for m, p, _ in fake.calls]
    assert ("POST", "/git/refs") in methods and ("POST", "/pulls") in methods
    assert not any("merge" in p for _, p in methods) and not any(p.startswith("/git/refs/heads/main") for _, p in methods)
    put = next(b for m, p, b in fake.calls if m == "PUT")
    assert put["branch"] == out["branch"] and "yaml.safe_load" in base64.b64decode(put["content"]).decode()
    pr = next(b for m, p, b in fake.calls if p == "/pulls")
    assert pr["base"] == "main" and "nothing is merged automatically" in pr["body"]
    logs = client.get("/api/audit-logs", params={"repository_id": rid}).json()["items"]
    assert any(l["action"] == "autofix.pull_request_opened" for l in logs)


@needs_scanners
def test_autofix_verify_on_sample_clears_findings_and_introduces_none(client, sync_scans):
    r = client.post("/api/demo/sample-repository")
    rid = r.json()["id"] if r.status_code == 201 else next(
        x["id"] for x in client.get("/api/repositories").json()["items"] if x["name"] == "vulnerable-shop (sample)")
    v = client.post(f"/api/repositories/{rid}/autofix/verify")
    assert v.status_code == 202, v.text
    s = client.get(f"/api/scans/{v.json()['scan_id']}").json()["summary"]
    assert s["introduced"] == 0 and s["fixed"] > 0 and s["pr_gate"]["result"] == "pass"
    assert s["scope"]["mode"] == "incremental"


# ---------- trends
def test_trends_score_series_buckets_and_mttr(client):
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        repo = Repository(name="trend-repo", source_type="zip")
        db.add(repo)
        db.flush()
        for i, score in enumerate((20.0, 35.0, 60.0)):
            db.add(ScanJob(repository_id=repo.id, status="completed", trigger="manual", finished_at=now - timedelta(days=3 - i),
                           summary={"posture": {"security_score": score, "open_total": 10 - i, "release_status": "blocked"}}))
        db.add(ScanJob(repository_id=repo.id, status="completed", trigger="pull_request", finished_at=now,
                       summary={"posture": {"security_score": 99.0}}))  # PR scans never move the trend
        base = dict(repository_id=repo.id, scanners=["x"], rule_id="r", category="sast", title="t")
        db.add_all([
            Finding(**base, fingerprint=uuid.uuid4().hex, severity="high", status="resolved", first_seen_at=now - timedelta(days=3), resolved_at=now - timedelta(days=1)),
            Finding(**base, fingerprint=uuid.uuid4().hex, severity="critical", status="resolved", first_seen_at=now - timedelta(days=2), resolved_at=now - timedelta(days=1, hours=12)),
            Finding(**base, fingerprint=uuid.uuid4().hex, severity="low", status="open", first_seen_at=now - timedelta(days=2)),
        ])
        db.commit()
        rid = repo.id
    t = client.get("/api/dashboard/trends", params={"repository_id": rid}).json()
    assert [p["score"] for p in t["score_series"]] == [20.0, 35.0, 60.0]
    assert t["bucket"] == "day" and t["totals"] == {"introduced": 3, "fixed": 2}
    assert sum(p["introduced"] for p in t["periods"]) == 3 and sum(p["fixed"] for p in t["periods"]) == 2
    assert t["mttr_by_severity"] == {"high": 48.0, "critical": 12.0} and t["mttr_hours"] == 30.0
    assert client.get("/api/dashboard/trends", params={"bucket": "week"}).json()["bucket"] == "week"
    assert client.get("/api/dashboard/trends", params={"bucket": "year"}).status_code == 422


@pytest.fixture(autouse=True)
def _cleanup(client):
    """The test DB is shared for the session: leave no repositories behind for other modules."""
    before = {r["id"] for r in client.get("/api/repositories", params={"page_size": 100}).json()["items"]}
    yield
    for r in client.get("/api/repositories", params={"page_size": 100}).json()["items"]:
        if r["id"] not in before:
            client.delete(f"/api/repositories/{r['id']}")


def test_converge_moves_past_targets_with_newer_advisories(monkeypatch):
    """The lowest fixed version can have advisories of its own (seen on pygoat: Django 5.2.17). Auto-fix re-checks
    bumped Python manifests and moves forward until the target is clean."""
    from types import SimpleNamespace
    from app.scanners import adapters
    db = {("django", "5.2.17"): ["5.2.20"], ("django", "5.2.20"): []}
    calls = []

    class FakeTrivy:
        def executable(self):
            return "trivy"

        def run(self, src, out, timeout):
            text = (src / "requirements.txt").read_text()
            ver = text.split("==")[1].strip()
            calls.append(ver)
            fs = [SimpleNamespace(file_path="requirements.txt", package_name="Django", package_version=ver, fixed_version=f)
                  for f in db[("django", ver)]]
            return SimpleNamespace(status="succeeded", result=SimpleNamespace(findings=fs))
    monkeypatch.setattr(adapters, "TrivyAdapter", FakeTrivy)
    files = {"requirements.txt": "Django==5.2.17\n"}
    targets = {("requirements.txt", "django", "3.2"): "5.2.17"}
    assert autofix._converge(files, targets) == {}
    assert files["requirements.txt"] == "Django==5.2.20\n" and targets[("requirements.txt", "django", "3.2")] == "5.2.20"
    assert calls == ["5.2.17", "5.2.20"]
    db[("django", "5.2.20")] = [""]  # an advisory with no fix: stop and report it
    files, targets = {"requirements.txt": "Django==5.2.20\n"}, {("requirements.txt", "django", "3.2"): "5.2.20"}
    assert autofix._converge(files, targets) == {("requirements.txt", "django"): 1}
