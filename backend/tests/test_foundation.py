def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["ai_provider"] == "rule_based"


def test_repository_crud_and_audit(client):
    body = {"name": "demo-app", "source_type": "github", "url": "https://github.com/example/demo-app"}
    r = client.post("/api/repositories", json=body)
    assert r.status_code == 201, r.text
    repo = r.json()
    assert client.post("/api/repositories", json=body).status_code == 409
    assert client.get(f"/api/repositories/{repo['id']}").json()["name"] == "demo-app"
    assert client.get("/api/repositories?q=demo").json()["total"] >= 1
    assert client.get("/api/repositories/nope").status_code == 404

    r = client.patch(f"/api/repositories/{repo['id']}", json={"business_criticality": "high"})
    assert r.json()["business_criticality"] == "high"

    logs = client.get(f"/api/audit-logs?repository_id={repo['id']}").json()
    assert {e["action"] for e in logs["items"]} >= {"repository.created", "repository.updated"}
    csv = client.get("/api/audit-logs/export?format=csv")
    assert csv.status_code == 200 and "repository.created" in csv.text


def test_rejects_bad_input(client):
    bad = {"name": "x; rm -rf /", "source_type": "github", "url": "https://github.com/a/b"}
    assert client.post("/api/repositories", json=bad).status_code == 422
    not_gh = {"name": "x", "source_type": "github", "url": "https://evil.example/a"}
    assert client.post("/api/repositories", json=not_gh).status_code == 422


def test_dashboard_reflects_db(client):
    d = client.get("/api/dashboard/overview").json()
    assert d["repositories"] >= 1
    assert d["findings_total"] == 0
    assert d["security_debt"] == 0
    assert d["recent_events"]


def test_demo_sample_is_labeled(client, sync_scans):
    r = client.post("/api/demo/sample-repository")
    assert r.status_code == 201 and r.json()["is_demo"] is True
    assert client.post("/api/demo/sample-repository").status_code == 409
    assert client.get("/api/dashboard/overview").json()["demo_data_present"] is True
    other = client.get("/api/repositories?q=demo-app").json()["items"][0]
    assert client.post(f"/api/demo/sample-repository/{other['id']}/apply-fixes").status_code == 404
