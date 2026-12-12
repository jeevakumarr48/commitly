"""Real-time events, GitHub webhook, differential PR gate, commit status, SARIF and the CI command."""
import asyncio
import hashlib
import hmac
import io
import json
import shutil
import uuid
import zipfile
from pathlib import Path

import pytest

from app.config import get_settings
from app.events import bus

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
_spec = __import__("importlib.util").util.spec_from_file_location("demo_builder", SAMPLES / "build_demo_zips.py")
demo = __import__("importlib.util").util.module_from_spec(_spec)
_spec.loader.exec_module(demo)
HAS = shutil.which("semgrep") and shutil.which("gitleaks")
needs_scanners = pytest.mark.skipif(not HAS, reason="needs semgrep and gitleaks installed")
SECRET = "test-webhook-secret"


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _post_hook(client, event: str, payload: dict, secret: str = SECRET, sig: str | None = None):
    body = json.dumps(payload).encode()
    return client.post("/api/webhooks/github", content=body,
                       headers={"X-GitHub-Event": event, "X-GitHub-Delivery": str(uuid.uuid4()),
                                "X-Hub-Signature-256": sig or _sign(body, secret), "Content-Type": "application/json"})


@pytest.fixture
def hook_secret(monkeypatch):
    monkeypatch.setattr(get_settings(), "github_webhook_secret", SECRET)


# ---------- event bus / SSE
def test_bus_delivers_threadsafe_and_filters_by_repo():
    async def run():
        a, b = bus.subscribe("repoA"), bus.subscribe(None)
        import threading
        t = threading.Thread(target=lambda: (bus.publish("x.one", "repoA", n=1), bus.publish("x.two", "repoB", n=2)))
        t.start(); t.join()
        await asyncio.sleep(0.05)
        got_a = [a.queue.get_nowait()["type"] for _ in range(a.queue.qsize())]
        got_b = [b.queue.get_nowait()["type"] for _ in range(b.queue.qsize())]
        bus.unsubscribe(a); bus.unsubscribe(b)
        return got_a, got_b
    got_a, got_b = asyncio.run(run())
    assert got_a == ["x.one"] and got_b == ["x.one", "x.two"]
    last = bus.recent[-1]["id"]
    assert [e["type"] for e in bus.since(last - 2)][-2:] == ["x.one", "x.two"]


def test_recent_events_endpoint(client):
    bus.publish("test.ping", None, hello="world")
    items = client.get("/api/events/recent?limit=5").json()["items"]
    assert items[0]["type"] == "test.ping" and items[0]["data"] == {"hello": "world"}


# ---------- webhook security
def test_webhook_disabled_without_secret(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "github_webhook_secret", "")
    assert _post_hook(client, "ping", {}).status_code == 503


def test_webhook_rejects_bad_signature_and_replay(client, hook_secret):
    assert _post_hook(client, "ping", {"zen": "x"}, sig="sha256=" + "0" * 64).status_code == 401
    assert _post_hook(client, "ping", {"zen": "x"}, secret="wrong").status_code == 401
    body = b'{"zen":"x"}'
    h = {"X-GitHub-Event": "ping", "X-GitHub-Delivery": "same-id-1", "X-Hub-Signature-256": _sign(body)}
    assert client.post("/api/webhooks/github", content=body, headers=h).json() == {"status": "pong"}
    assert client.post("/api/webhooks/github", content=body, headers=h).json() == {"status": "duplicate"}


def test_webhook_ignores_unknown_repo_and_other_branches(client, hook_secret):
    r = _post_hook(client, "push", {"ref": "refs/heads/main", "repository": {"html_url": "https://github.com/nobody/nothing"}})
    assert r.json()["status"] == "ignored"
    client.post("/api/repositories", json={"name": "hooked", "url": "https://github.com/acme/hooked", "default_branch": "main"})
    r = _post_hook(client, "push", {"ref": "refs/heads/feature", "repository": {"html_url": "https://github.com/acme/hooked"}})
    assert r.json()["status"] == "ignored" and "feature" in r.json()["reason"]
    r = _post_hook(client, "pull_request", {"action": "opened", "repository": {"html_url": "https://github.com/acme/hooked"},
                                            "pull_request": {"number": 1, "head": {"ref": "x;rm -rf", "repo": {"clone_url": "https://github.com/a/b.git"}}}})
    assert r.status_code == 422  # unsafe branch name never reaches git
    r = _post_hook(client, "pull_request", {"action": "opened", "repository": {"html_url": "https://github.com/acme/hooked"},
                                            "pull_request": {"number": 1, "head": {"ref": "ok", "repo": {"clone_url": "http://evil.example/x.git"}}}})
    assert r.status_code == 422


# ---------- end to end: push scan, then differential PR scan via webhook (git clone replaced by a local copy)
def _local_clone(mapping):
    def fake(url, branch, dest, timeout=120):
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(mapping[branch], dest)
        return "a" * 40
    return fake


@needs_scanners
def test_webhook_push_then_pull_request_gate(client, sync_scans, hook_secret, monkeypatch, tmp_path):
    from app.engine import orchestrator
    from app.integrations import github_status
    fixed = demo.export(tmp_path / "base")
    (fixed / "app" / "config.py").write_text("import os\nSTRIPE = os.environ.get('STRIPE_KEY')\n")
    leaky = tmp_path / "leaky"
    shutil.copytree(fixed, leaky)
    (leaky / "app" / "new.py").write_text('GITHUB_TOKEN = "ghp_' + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2" + '"\n')
    monkeypatch.setattr(orchestrator, "git_clone", _local_clone({"main": fixed, "feature/leak": leaky, "feature/clean": fixed}))
    posted = []
    monkeypatch.setattr(github_status, "report", lambda repo, scan: posted.append(github_status.build_status(scan)) or True)

    repo = client.post("/api/repositories", json={"name": "gh-e2e", "url": "https://github.com/acme/gh-e2e", "default_branch": "main"}).json()
    assert client.get(f"/api/scans?repository_id={repo['id']}").json()["total"] == 0
    r = _post_hook(client, "push", {"ref": "refs/heads/main", "after": "b" * 40, "repository": {"html_url": "https://github.com/acme/gh-e2e"}})
    assert r.json()["status"] == "queued"
    base = client.get(f"/api/repositories/{repo['id']}").json()
    baseline_open = client.get(f"/api/findings?repository_id={repo['id']}&status=open").json()["total"]
    events = [e["type"] for e in client.get(f"/api/events/recent?repository_id={repo['id']}&limit=50").json()["items"]]
    assert {"scan.queued", "scan.started", "scanner.started", "scanner.finished", "scan.finished"} <= set(events)

    def pr(ref, n):
        return _post_hook(client, "pull_request", {"action": "opened", "repository": {"html_url": "https://github.com/acme/gh-e2e"},
                                                   "pull_request": {"number": n, "title": "t", "html_url": f"https://github.com/acme/gh-e2e/pull/{n}",
                                                                    "head": {"ref": ref, "sha": "c" * 40, "repo": {"clone_url": "https://github.com/acme/gh-e2e.git"}},
                                                                    "base": {"ref": "main"}}})
    assert pr("feature/leak", 7).json()["status"] == "queued"
    scan = client.get(f"/api/scans?repository_id={repo['id']}").json()["items"][0]
    assert scan["trigger"] == "pull_request"
    s = scan["summary"]
    assert s["pr_gate"]["result"] == "fail" and any("secret" in x for x in s["pr_gate"]["reasons"])
    assert s["introduced"] >= 1 and any(x["category"] == "secret" for x in s["introduced_items"])
    assert posted[-1]["state"] == "failure" and posted[-1]["context"] == "commitly/pr-gate"
    # PR scans are read-only: the default branch's findings and release decision are untouched
    assert client.get(f"/api/findings?repository_id={repo['id']}&status=open").json()["total"] == baseline_open
    assert client.get(f"/api/repositories/{repo['id']}").json()["release_status"] == base["release_status"]

    assert pr("feature/clean", 8).json()["status"] == "queued"
    s = client.get(f"/api/scans?repository_id={repo['id']}").json()["items"][0]["summary"]
    assert s["introduced"] == 0 and s["pr_gate"]["result"] == "pass" and posted[-1]["state"] == "success"

    sarif = client.get(f"/api/repositories/{repo['id']}/sarif").json()
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == baseline_open


# ---------- commit status (no network: opener injected)
def test_github_status_only_with_token_and_valid_target(monkeypatch):
    from types import SimpleNamespace
    from app.integrations import github_status as gs
    scan = SimpleNamespace(summary={"pull_request": {"head_sha": "d" * 40}, "pr_gate": {"result": "pass", "reasons": ["ok"]}, "introduced": 0, "fixed": 2})
    repo = SimpleNamespace(url="https://github.com/acme/app")
    calls = []

    class Resp:
        status = 201
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def opener(req, timeout):
        calls.append(req)
        return Resp()
    monkeypatch.setattr(get_settings(), "github_token", "")
    assert gs.report(repo, scan, opener) is False and not calls
    monkeypatch.setattr(get_settings(), "github_token", "tkn")
    assert gs.report(SimpleNamespace(url="https://evil.example/acme/app"), scan, opener) is False
    assert gs.report(repo, scan, opener) is True
    req = calls[-1]
    assert req.full_url == f"https://api.github.com/repos/acme/app/statuses/{'d' * 40}"
    assert json.loads(req.data)["state"] == "success"


# ---------- CI command
@needs_scanners
def test_cli_release_and_pr_gate(tmp_path, monkeypatch, capsys):
    from app import cli
    vuln = demo.export(tmp_path / "v")
    sarif, md, js = tmp_path / "o.sarif", tmp_path / "o.md", tmp_path / "o.json"
    assert cli.main(["scan", str(vuln), "--sarif", str(sarif), "--markdown", str(md), "--json", str(js)]) == 1
    out = json.loads(js.read_text())
    assert out["mode"] == "release" and out["release_status"] == "blocked" and out["passed"] is False
    assert json.loads(sarif.read_text())["runs"][0]["results"]
    assert "Commitly security gate" in md.read_text()
    assert cli.main(["scan", str(vuln), "--baseline", str(vuln), "--json", str(js)]) == 0  # same code: nothing introduced
    assert json.loads(js.read_text())["introduced"] == 0
    assert cli.main(["scan", str(vuln), "--fail-on", "never"]) == 0
