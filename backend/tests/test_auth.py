"""API-key auth with admin and viewer roles. Uses its own app instance so other tests stay in local mode."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth import AuthMiddleware, authenticate, parse_keys
from app.config import get_settings
from app.deps import current_actor
from fastapi import Depends

ADMIN, VIEWER = "admin-secret-0123456789", "viewer-secret-0123456789"


@pytest.fixture
def secured(monkeypatch):
    monkeypatch.setattr(get_settings(), "api_keys", f"alice:admin:{ADMIN},board:viewer:{VIEWER}")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)

    @app.get("/api/health")
    def health():
        return {"ok": True}

    @app.get("/api/thing")
    def read(actor: str = Depends(current_actor)):
        return {"actor": actor}

    @app.post("/api/thing")
    def write(actor: str = Depends(current_actor)):
        return {"actor": actor}
    return TestClient(app)


def test_keys_are_validated():
    with pytest.raises(ValueError):
        parse_keys("bob:root:short")
    assert parse_keys("") == []
    keys = parse_keys(f"a:admin:{ADMIN}")
    assert authenticate(keys, f"Bearer {ADMIN}").name == "a" and authenticate(keys, "Bearer nope") is None
    assert authenticate(keys, None) is None


def test_roles_enforced(secured):
    c = secured
    assert c.get("/api/health").status_code == 200  # public
    assert c.get("/api/thing").status_code == 401
    assert c.get("/api/thing", headers={"Authorization": "Bearer wrong-wrong-wrong"}).status_code == 401
    assert c.get("/api/thing", headers={"Authorization": f"Bearer {VIEWER}"}).json() == {"actor": "board"}
    assert c.post("/api/thing", headers={"Authorization": f"Bearer {VIEWER}"}).status_code == 403
    assert c.post("/api/thing", headers={"Authorization": f"Bearer {ADMIN}"}).json() == {"actor": "alice"}


def test_local_mode_without_keys(client):
    assert client.get("/api/repositories").status_code == 200
