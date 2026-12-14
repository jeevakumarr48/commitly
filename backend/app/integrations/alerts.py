"""Optional alerts to Slack or any HTTPS webhook when a release changes state or a pull request fails its gate.

Off unless SF_ALERT_WEBHOOK_URL is set. Free: Slack incoming webhooks, Microsoft Teams/Discord-compatible relays or
your own endpoint. Best effort and asynchronous: an alert can never slow down or fail a scan.

What is sent: repository name, verdict, score, counts and policy reasons. Never source code, finding evidence,
secret values or API keys. With SF_ALERT_WEBHOOK_SECRET set, each request carries an HMAC-SHA256 signature
(X-Commitly-Signature: sha256=<hex>) so the receiver can verify it came from this Commitly server.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import urllib.request
from urllib.parse import urlparse

from ..config import get_settings
from ..redaction import redact

log = logging.getLogger("commitly.alerts")
VERDICT = {"ready": "Ready to ship", "warnings": "Ship with care", "blocked": "Not ready to ship"}
ICON = {"ready": ":white_check_mark:", "warnings": ":warning:", "blocked": ":no_entry:", "fail": ":x:", "pass": ":white_check_mark:"}


def configured() -> dict:
    s = get_settings()
    url = s.alert_webhook_url.strip()
    if not url:
        return {"enabled": False, "kind": None}
    return {"enabled": valid_url(url), "kind": kind(url), "signed": bool(s.alert_webhook_secret)}


def valid_url(url: str) -> bool:
    u = urlparse(url)
    return u.scheme == "https" and bool(u.hostname) and not u.username and not u.password


def kind(url: str) -> str:
    return "slack" if (urlparse(url).hostname or "").endswith("hooks.slack.com") else "webhook"


def release_event(repo, previous: str | None, ev) -> dict | None:
    """An alert only when the verdict changes, so a noisy repository does not page anyone on every scan."""
    if ev.status == previous or ev.is_simulation:
        return None
    if previous is None and ev.status == "ready":
        return None  # first scan of a clean repository: nothing to act on
    reasons = [r["text"] for r in (ev.reasons or [])][:5]
    return {"event": "release.changed", "repository": repo.name, "repository_id": repo.id,
            "previous": previous, "status": ev.status, "verdict": VERDICT.get(ev.status, ev.status),
            "readiness_score": ev.readiness_score, "reasons": reasons}


def pr_event(repo, scan) -> dict | None:
    s = scan.summary or {}
    gate = s.get("pr_gate") or {}
    if gate.get("result") != "fail":
        return None
    pr = s.get("pull_request") or {}
    return {"event": "pull_request.failed", "repository": repo.name, "repository_id": repo.id,
            "pull_request": pr.get("number"), "title": pr.get("title"), "introduced": s.get("introduced", 0),
            "fixed": s.get("fixed", 0), "reasons": list(gate.get("reasons") or [])[:5]}


def slack_text(p: dict) -> str:
    reasons = "".join(f"\n• {r}" for r in p.get("reasons") or [])
    if p["event"] == "release.changed":
        was = f" (was {VERDICT.get(p['previous'], p['previous'])})" if p.get("previous") else ""
        return f"{ICON.get(p['status'], '')} *{p['repository']}*: {p['verdict']}{was}, readiness {p['readiness_score']}{reasons}"
    num = f" #{p['pull_request']}" if p.get("pull_request") else ""
    return (f"{ICON['fail']} *{p['repository']}* pull request{num} failed the security gate: "
            f"{p['introduced']} new, {p['fixed']} fixed{reasons}")


def body_for(url: str, payload: dict) -> bytes:
    data = {"text": slack_text(payload)} if kind(url) == "slack" else {**payload, "text": slack_text(payload)}
    return redact(json.dumps(data)).encode()


def send(payload: dict, opener=urllib.request.urlopen) -> bool:
    s = get_settings()
    url = s.alert_webhook_url.strip()
    if not (url and valid_url(url)):
        return False
    body = body_for(url, payload)
    headers = {"Content-Type": "application/json", "User-Agent": "commitly"}
    if s.alert_webhook_secret:
        headers["X-Commitly-Signature"] = "sha256=" + hmac.new(s.alert_webhook_secret.encode(), body, hashlib.sha256).hexdigest()
    try:
        with opener(urllib.request.Request(url, data=body, method="POST", headers=headers), timeout=10) as r:
            return 200 <= r.status < 300
    except Exception as e:  # noqa: BLE001 - alerts are best effort
        log.warning("Alert webhook failed: %s", type(e).__name__)
        return False


def dispatch(payload: dict | None) -> None:
    """Fire and forget on a daemon thread."""
    if payload and configured()["enabled"]:
        threading.Thread(target=send, args=(payload,), daemon=True, name="commitly-alert").start()
