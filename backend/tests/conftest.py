import os
import tempfile

_tmp = tempfile.mkdtemp()
os.environ["SF_DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["SF_DATA_DIR"] = f"{_tmp}/data"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def sync_scans(monkeypatch):
    """Run scans inline instead of in the background pool, so tests are deterministic."""
    from app.engine import orchestrator
    monkeypatch.setattr(orchestrator, "enqueue", orchestrator.run_scan_safely)
