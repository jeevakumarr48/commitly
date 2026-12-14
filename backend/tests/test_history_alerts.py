"""Secrets in git history and outgoing alerts."""
import hashlib
import hmac
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from app.config import get_settings
from app.engine import history
from app.integrations import alerts

needs_git_gitleaks = pytest.mark.skipif(not (shutil.which("git") and history.gitleaks_exe()), reason="git and gitleaks required")


# ------------------------------------------------------------------ history: pure logic
def test_build_items_labels_deleted_vs_still_present():
    raw = [
        {"RuleID": "github-pat", "File": "deploy/release.env", "StartLine": 2, "Commit": "a" * 40, "Date": "2026-11-09T15:30:00Z",
         "Message": "Add release deploy settings\n\nbody", "Description": "GitHub Personal Access Token"},
        {"RuleID": "github-pat", "File": "deploy/release.env", "StartLine": 2, "Commit": "a" * 40, "Date": "2026-11-09T15:30:00Z"},
        {"RuleID": "aws-access-token", "File": "app/config.py", "StartLine": 7, "Commit": "b" * 40, "Date": "2026-11-02T10:00:00Z"},
    ]
    items = history.build_items(raw, current={("app/config.py", "aws-access-token")})
    assert len(items) == 2  # duplicates collapse
    assert items[0]["status"] == history.DELETED and items[0]["file"] == "deploy/release.env"
    assert items[0]["commit"] == "a" * 12 and items[0]["message"] == "Add release deploy settings"
    assert items[1]["status"] == history.STILL
    assert all("Secret" not in i and "Match" not in i for i in items)  # values are never stored


def test_zip_upload_has_no_history_source():
    repo = SimpleNamespace(source_type="zip", url=None, is_demo=False, workspace_path="/tmp/x", id="r1")
    assert history.source_for(repo) == ""
    gh = SimpleNamespace(source_type="github", url="https://github.com/o/r", is_demo=False, workspace_path=None, id="r2")
    assert history.source_for(gh) == "clone"


# ------------------------------------------------------------------ history: end to end with real gitleaks
@needs_git_gitleaks
def test_sample_history_finds_deleted_token(client, sync_scans):
    sample = next((r for r in client.get("/api/repositories").json()["items"] if r["name"] == "vulnerable-shop (sample)"), None)
    if sample is None:
        sample = client.post("/api/demo/sample-repository").json()
    r = client.post(f"/api/repositories/{sample['id']}/history-secrets")
    assert r.status_code == 202
    latest = client.get(f"/api/repositories/{sample['id']}/history-secrets").json()["latest"]
    assert latest["status"] == "completed", latest
    assert latest["commits_scanned"] == 3
    leaked = [i for i in latest["items"] if i["file"] == "deploy/release.env"]
    assert leaked and leaked[0]["status"] == history.DELETED
    assert latest["deleted_in_history"] >= 1
    assert "SAMPLEhistory" not in json.dumps(latest)  # redacted by gitleaks, never stored
    log = subprocess.run(["git", "-C", str(history.sample_history_dir(SimpleNamespace(id=sample["id"]))), "log", "--oneline"],
                         capture_output=True, text=True).stdout
    assert "Remove deploy settings" in log


# ------------------------------------------------------------------ alerts
def _ev(status, prev_reasons=None):
    return SimpleNamespace(status=status, is_simulation=False, readiness_score=12.5,
                           reasons=prev_reasons or [{"type": "blocking", "text": "No critical vulnerabilities: 1 open"}])


def test_release_alert_only_on_change():
    repo = SimpleNamespace(name="shop", id="r")
    assert alerts.release_event(repo, "blocked", _ev("blocked")) is None
    assert alerts.release_event(repo, None, _ev("ready")) is None  # clean first scan: nothing to act on
    p = alerts.release_event(repo, "warnings", _ev("blocked"))
    assert p["verdict"] == "Not ready to ship" and p["previous"] == "warnings"
    assert "shop" in alerts.slack_text(p) and "was Ship with care" in alerts.slack_text(p)


def test_pr_alert_only_on_failure():
    repo = SimpleNamespace(name="shop", id="r")
    ok = SimpleNamespace(summary={"pr_gate": {"result": "pass", "reasons": []}})
    bad = SimpleNamespace(summary={"pr_gate": {"result": "fail", "reasons": ["1 new secret"]}, "introduced": 2, "fixed": 0,
                                   "pull_request": {"number": 7}})
    assert alerts.pr_event(repo, ok) is None
    text = alerts.slack_text(alerts.pr_event(repo, bad))
    assert "#7" in text and "2 new" in text and "1 new secret" in text


def test_send_signs_redacts_and_formats(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "alert_webhook_url", "https://hooks.slack.com/services/T/B/x")
    monkeypatch.setattr(s, "alert_webhook_secret", "shh")
    sent = {}

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def opener(req, timeout):
        sent["body"], sent["headers"] = req.data, dict(req.header_items())
        return Resp()

    token = "ghp" + "_" + "A" * 36
    p = {"event": "release.changed", "repository": "shop", "previous": None, "status": "blocked", "verdict": "Not ready to ship",
         "readiness_score": 1, "reasons": [f"leaked {token}"]}
    assert alerts.send(p, opener=opener) is True
    body = json.loads(sent["body"])
    assert set(body) == {"text"}  # Slack format
    assert token not in sent["body"].decode()
    sig = sent["headers"]["X-commitly-signature"]
    assert sig == "sha256=" + hmac.new(b"shh", sent["body"], hashlib.sha256).hexdigest()


def test_send_refuses_non_https(monkeypatch):
    monkeypatch.setattr(get_settings(), "alert_webhook_url", "http://example.invalid/hook")
    assert alerts.configured()["enabled"] is False
    assert alerts.send({"event": "x"}, opener=lambda *a, **k: 1 / 0) is False


def test_alert_endpoints(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "alert_webhook_url", "")
    assert client.get("/api/alerts").json() == {"enabled": False, "kind": None}
    assert client.post("/api/alerts/test").status_code == 400


# ------------------------------------------------------------------ release report
def test_release_report_markdown(client, sync_scans):
    repos = client.get("/api/repositories").json()["items"]
    sample = next((r for r in repos if r["name"] == "vulnerable-shop (sample)"), None) or client.post("/api/demo/sample-repository").json()
    r = client.get(f"/api/repositories/{sample['id']}/release-report.md")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers["content-disposition"]
    md = r.text
    assert md.startswith("# Release report: vulnerable-shop (sample)")
    assert "Sample data" in md and "## Policy decisions" in md and "| Policy | Version |" in md
    assert "**Verdict:" in md and "## Secrets in git history" in md
    assert "ghp_" not in md and "sk_live" not in md  # no secret values
    body, tail = md.rsplit("Report SHA-256: `", 1)
    assert hashlib.sha256(body.encode()).hexdigest() == tail.split("`")[0]
