"""License compliance: SPDX normalization, categories, registry lookup, policies, PR gate."""
import json
import shutil
import uuid
from types import SimpleNamespace

import pytest

from app.database import SessionLocal
from app.engine import licenses
from app.engine.licenses import classify
from app.engine.policy import evaluate_policy
from app.models import Dependency, Finding, Repository, ScanJob
from app.scanners.base import Component

needs_trivy = pytest.mark.skipif(not shutil.which("trivy"), reason="needs trivy installed")


@pytest.mark.parametrize("raw,category,ids", [
    ("MIT", "permissive", ["MIT"]),
    ("MIT License", "permissive", ["MIT"]),
    ("Apache Software License", "permissive", ["Apache-2.0"]),
    ("Python Software Foundation License", "permissive", ["PSF-2.0"]),
    ("(Apache-2.0 OR BSD-3-Clause) AND PSF-2.0", "permissive", ["Apache-2.0", "PSF-2.0"]),
    ("MIT OR GPL-3.0", "permissive", ["MIT"]),                       # a choice: least restrictive
    ("MIT AND GPL-3.0", "strong-copyleft", ["GPL-3.0-only"]),         # both apply: most restrictive
    (["MIT", "GPL-3.0-only"], "strong-copyleft", ["GPL-3.0-only"]),   # scanner list: conservative
    ("GPL-2.0 WITH Classpath-exception-2.0", "strong-copyleft", ["GPL-2.0-only"]),
    ("GPL v3", "strong-copyleft", ["GPL-3.0-only"]),
    ("LGPL-2.1+", "weak-copyleft", ["LGPL-2.1-or-later"]),
    ("MPL-2.0", "weak-copyleft", ["MPL-2.0"]),
    ("AGPL-3.0", "network-copyleft", ["AGPL-3.0-only"]),
    ("GNU Affero General Public License v3", "network-copyleft", ["AGPL-3.0-only"]),
    ("SSPL-1.0", "network-copyleft", ["SSPL-1.0"]),
    ("Elastic License 2.0", "source-available", ["Elastic-2.0"]),
    ("BUSL-1.1", "source-available", ["BUSL-1.1"]),
    ("UNLICENSED", "proprietary", ["LicenseRef-Proprietary"]),
    ("Commercial", "proprietary", ["LicenseRef-Proprietary"]),
    ("SEE LICENSE IN LICENSE.md", "unknown", []),                     # never guessed
    ("https://www.highcharts.com/license", "unknown", []),
    (None, "unknown", []),
    ("", "unknown", []),
])
def test_classify(raw, category, ids):
    v = classify(raw)
    assert (v.category, v.ids) == (category, ids)


def _c(name, lic, manifest="web/package-lock.json", version="1.0.0", eco="npm"):
    return ("trivy", Component(name=name, version=version, licenses=[lic] if lic else [], ecosystem=eco, manifest_path=manifest))


def test_findings_only_for_risky_categories():
    out = licenses.findings_for([_c("a", "MIT"), _c("b", "GPL-3.0-only"), _c("c", "AGPL-3.0"), _c("d", None),
                                 _c("e", "LGPL-3.0"), _c("f", "UNLICENSED"), _c("c", "AGPL-3.0")])
    got = {(f.package_name, f.severity, f.rule_id) for f in out}
    assert got == {("b", "medium", "license/strong-copyleft"), ("c", "high", "license/network-copyleft"),
                   ("e", "low", "license/weak-copyleft"), ("f", "high", "license/proprietary")}
    assert all(f.category == "license" and f.file_path == "web/package-lock.json" for f in out)


def test_license_fingerprint_survives_version_bump():
    from app.engine.ingest import fingerprint
    a = licenses.findings_for([_c("x", "GPL-3.0", version="1.0")])[0]
    b = licenses.findings_for([_c("x", "GPL-3.0", version="2.0")])[0]
    c = licenses.findings_for([_c("y", "GPL-3.0", version="1.0")])[0]
    assert fingerprint("r", a, None) == fingerprint("r", b, None) != fingerprint("r", c, None)


def test_registry_lookup_is_validated_cached_and_parsed(monkeypatch, tmp_path):
    monkeypatch.setattr(licenses, "_cache_path", lambda: tmp_path / "cache.json")
    calls = []
    docs = {
        "https://pypi.org/pypi/django/4.2/json": {"info": {"license": "BSD-3-Clause", "classifiers": []}},
        "https://pypi.org/pypi/pyqt5/5.15/json": {"info": {"license": "", "classifiers": [
            "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]}},
        "https://pypi.org/pypi/newpkg/1.0/json": {"info": {"license_expression": "Apache-2.0 OR MIT", "license": "long text\n..."}},
        "https://registry.npmjs.org/ag-grid-enterprise/31.0.0": {"license": "Commercial"},
        "https://registry.npmjs.org/@scope%2Fpkg/2.0.0": {"license": {"type": "MIT"}},
    }

    def fetch(url, timeout):
        calls.append(url)
        return docs.get(url)  # None = offline / 404
    pkgs = [("pip", "django", "4.2"), ("pip", "pyqt5", "5.15"), ("pip", "newpkg", "1.0"), ("npm", "ag-grid-enterprise", "31.0.0"),
            ("npm", "@scope/pkg", "2.0.0"), ("pip", "missing", "1.0"), ("pip", "../etc/passwd", "1"), ("cargo", "serde", "1.0")]
    got = licenses.lookup_many(pkgs, fetch=fetch)
    assert got[pkgs[0]] == "BSD-3-Clause" and classify(got[pkgs[1]]).category == "strong-copyleft"
    assert got[pkgs[2]] == "Apache-2.0 OR MIT" and got[pkgs[3]] == "Commercial" and got[pkgs[4]] == "MIT"
    assert got[pkgs[5]] is None and pkgs[6] not in got and pkgs[7] not in got  # unsafe name and unsupported ecosystem: no request
    assert not any(".." in u for u in calls) and len(calls) == 6
    calls.clear()
    licenses.lookup_many(pkgs, fetch=fetch)
    assert calls == ["https://pypi.org/pypi/missing/1.0/json"]  # answers cached; network failures retried


def test_enrich_fills_only_missing_and_is_off_by_default(monkeypatch):
    deps = [_c("a", None, eco="pip", manifest="requirements.txt"), _c("b", "MIT")]
    assert licenses.enrich(deps, enabled=False) == 0 and deps[0][1].licenses == []
    monkeypatch.setattr(licenses, "lookup_many", lambda pk: {p: "AGPL-3.0" for p in pk})
    assert licenses.enrich(deps, enabled=True) == 1 and deps[0][1].licenses == ["AGPL-3.0"] and deps[1][1].licenses == ["MIT"]
    f = licenses.findings_for(deps)[0]
    assert f.extra["license_evidence"] == "the package registry" and f.severity == "high"


def test_policies_use_exact_spdx_and_categories(client):
    with SessionLocal() as db:
        repo = Repository(name=f"lic-{uuid.uuid4().hex[:6]}", source_type="zip")
        db.add(repo)
        db.flush()
        scan = ScanJob(repository_id=repo.id, trigger="manual", status="completed", summary={})
        db.add(scan)
        db.flush()
        db.add(Dependency(repository_id=repo.id, scan_id=scan.id, name="libfoo", version="1", license="LGPL-3.0-only", source="trivy"))
        base = dict(repository_id=repo.id, scanners=["license"], category="license", status="open", package_name="x", package_version="1")
        db.add_all([Finding(**base, fingerprint=uuid.uuid4().hex, rule_id="license/network-copyleft", severity="high", title="t"),
                    Finding(**base, fingerprint=uuid.uuid4().hex, rule_id="license/weak-copyleft", severity="low", title="t")])
        db.flush()
        # "GPL-3.0" must not match an LGPL package (the old substring check did)
        assert evaluate_policy(db, repo, "prohibited_licenses", {"licenses": ["GPL-3.0"]}).result == "pass"
        assert evaluate_policy(db, repo, "prohibited_licenses", {"licenses": ["LGPL-3.0"]}).result == "fail"
        d = evaluate_policy(db, repo, "license_categories", {"categories": ["network-copyleft", "proprietary"]})
        assert d.result == "fail" and d.evidence["count"] == 1 and len(d.finding_ids) == 1
        assert evaluate_policy(db, repo, "license_categories", {"categories": ["strong-copyleft"]}).result == "pass"
        db.delete(repo)
        db.commit()


def test_license_policy_params_are_validated(client):
    bad = client.post("/api/policies", json={"key": "lic-bad", "name": "x", "rule_type": "license_categories", "action": "block",
                                             "params": {"categories": ["permissive"]}})
    assert bad.status_code == 422
    assert {"license-block-network-copyleft", "license-review-copyleft"} <= {p["key"] for p in client.get("/api/policies").json()}


def _project(root, extra: dict[str, str]):
    web = root / "web"
    web.mkdir(parents=True)
    pkgs = {"": {"name": "shop", "version": "1.0.0", "dependencies": {"express": "4.18.2", **{k: "1.0.0" for k in extra}}},
            "node_modules/express": {"version": "4.18.2", "license": "MIT"}}
    pkgs.update({f"node_modules/{k}": {"version": "1.0.0", "license": v} for k, v in extra.items()})
    (web / "package-lock.json").write_text(json.dumps({"name": "shop", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
                                                       "packages": pkgs}))
    (web / "package.json").write_text(json.dumps({"name": "shop", "version": "1.0.0", "dependencies": pkgs[""]["dependencies"]}))


@needs_trivy
def test_scan_blocks_release_and_pr_gate_flags_new_license(client, tmp_path):
    from app.engine import orchestrator
    from app.workspace import repo_workspace
    base, head = tmp_path / "base", tmp_path / "head"
    _project(base, {"gpl-widget": "GPL-3.0-only"})
    _project(head, {"gpl-widget": "GPL-3.0-only", "agpl-server": "AGPL-3.0-only"})
    with SessionLocal() as db:
        repo = Repository(name=f"lic-e2e-{uuid.uuid4().hex[:6]}", source_type="zip")
        db.add(repo)
        db.flush()
        ws = repo_workspace(repo.id)
        shutil.copytree(base, ws, dirs_exist_ok=True)
        repo.workspace_path = str(ws)
        scan = ScanJob(repository_id=repo.id, trigger="manual", summary={})
        db.add(scan)
        db.commit()
        rid, sid = repo.id, scan.id
    orchestrator.run_scan(sid)

    rep = client.get(f"/api/repositories/{rid}/licenses").json()
    assert rep["available"] and rep["by_category"]["strong-copyleft"] == 1 and rep["risky"] == 1 and rep["open_findings"] == 1
    gpl = next(p for p in rep["packages"] if p["name"] == "gpl-widget")
    assert gpl["spdx"] == ["GPL-3.0-only"] and gpl["finding_id"]
    ev = client.get(f"/api/repositories/{rid}").json()
    assert ev["release_status"] in ("warnings", "blocked")  # strong copyleft needs approval
    with SessionLocal() as db:
        s = db.get(ScanJob, sid)
        assert "license" in s.summary["scanners_succeeded"] and s.summary["licenses"]["lookup_enabled"] is False
        pr = ScanJob(repository_id=rid, trigger="pull_request", summary={"pull_request": {"local_path": str(head), "number": 7}})
        db.add(pr)
        db.commit()
        pid = pr.id
    orchestrator.run_scan(pid)
    with SessionLocal() as db:
        s = db.get(ScanJob, pid).summary
        assert s["pr_gate"]["result"] == "fail"
        assert any("license" in r for r in s["pr_gate"]["reasons"])
        new = [x for x in s["introduced_items"] if x["category"] == "license"]
        assert [x["rule_id"] for x in new] == ["license/network-copyleft"]  # the existing GPL package is not "new"
        db.delete(db.get(Repository, rid))
        db.commit()
