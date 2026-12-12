"""Optional API-key authentication with two roles (least privilege).

SF_API_KEYS="alice:admin:<long-random>,dashboard:viewer:<long-random>"
  admin  - everything
  viewer - read-only (GET/HEAD)
When SF_API_KEYS is empty Commitly runs in local single-user mode (bound to localhost by default).
/api/health stays public; /api/webhooks/github is authenticated by its HMAC signature instead.
Pure ASGI middleware so streaming responses (Server-Sent Events) are not buffered."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from .config import get_settings

PUBLIC = {"/api/health", "/api/webhooks/github"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class Key:
    name: str
    role: str
    digest: bytes


def parse_keys(raw: str) -> list[Key]:
    keys = []
    for part in filter(None, (p.strip() for p in raw.split(","))):
        name, role, secret = (part.split(":", 2) + ["", ""])[:3]
        if role not in ("admin", "viewer") or len(secret) < 16 or not name:
            raise ValueError(f"Invalid SF_API_KEYS entry for '{name or '?'}': use name:admin|viewer:<secret of 16+ chars>")
        keys.append(Key(name, role, hashlib.sha256(secret.encode()).digest()))
    return keys


def authenticate(keys: list[Key], header: str | None) -> Key | None:
    if not header or not header.lower().startswith("bearer "):
        return None
    d = hashlib.sha256(header[7:].strip().encode()).digest()
    match = None
    for k in keys:  # compare against every key in constant time
        if hmac.compare_digest(k.digest, d):
            match = k
    return match


class AuthMiddleware:
    def __init__(self, app):
        self.app = app
        self.keys = parse_keys(get_settings().api_keys)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.keys:
            return await self.app(scope, receive, send)
        path, method = scope["path"], scope["method"]
        if not path.startswith("/api/") or path in PUBLIC or method == "OPTIONS":
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        key = authenticate(self.keys, headers.get("authorization"))
        if key is None:
            return await _deny(send, 401, "Missing or invalid API key")
        if key.role == "viewer" and method not in READ_METHODS:
            return await _deny(send, 403, "Viewer keys are read-only")
        scope.setdefault("state", {})["actor"] = key.name
        return await self.app(scope, receive, send)


async def _deny(send, status: int, detail: str):
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
    await send({"type": "http.response.body", "body": body})
