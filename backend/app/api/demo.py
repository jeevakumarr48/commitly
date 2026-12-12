"""Demo-data mode: loads the bundled, intentionally vulnerable sample app as a clearly labeled sample repository.
The findings are real scanner output for that sample, not fabricated numbers."""
import importlib.util
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..deps import current_actor
from ..models import Repository
from ..schemas import RepositoryOut
from ..workspace import WorkspaceError, extract_zip, repo_workspace
from .scans import _start_scan

router = APIRouter(tags=["demo"])
SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def _builder():
    spec = importlib.util.spec_from_file_location("sf_demo_builder", SAMPLES / "build_demo_zips.py")
    if not spec or not (SAMPLES / "build_demo_zips.py").is_file():
        raise HTTPException(404, "Sample project not found next to the backend (samples/vulnerable-shop)")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load(db: Session, repo: Repository, remediated: bool) -> None:
    tmp = repo_workspace(repo.id).with_suffix(".zip")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_bytes(_builder().build(remediated))
    try:
        extract_zip(tmp, repo_workspace(repo.id))
    except WorkspaceError as e:
        raise HTTPException(500, str(e)) from e
    finally:
        tmp.unlink(missing_ok=True)
    repo.workspace_path = str(repo_workspace(repo.id))


@router.post("/api/demo/sample-repository", response_model=RepositoryOut, status_code=201)
def load_sample(db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    existing = db.scalar(select(Repository).where(Repository.is_demo.is_(True), Repository.name == "vulnerable-shop (sample)"))
    if existing:
        raise HTTPException(409, "Sample repository already loaded")
    repo = Repository(name="vulnerable-shop (sample)", source_type="zip", business_criticality="high", internet_facing=True, is_demo=True)
    db.add(repo)
    db.flush()
    _load(db, repo, remediated=False)
    audit.record(db, "demo.sample_loaded", "repository", repo.id, repository_id=repo.id, actor=actor)
    db.commit()
    _start_scan(db, repo, actor)
    return repo


@router.post("/api/demo/sample-repository/{repo_id}/apply-fixes", response_model=RepositoryOut)
def apply_sample_fixes(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Replaces the sample's source with its pre-written remediated version, then rescans. Sample repos only."""
    repo = db.get(Repository, repo_id)
    if not repo or not repo.is_demo:
        raise HTTPException(404, "Sample repository not found")
    _load(db, repo, remediated=True)
    audit.record(db, "demo.sample_fixes_applied", "repository", repo.id, repository_id=repo.id, actor=actor)
    db.commit()
    _start_scan(db, repo, actor)
    return repo


SAMPLE_PR_FILE = '''"""Payment webhook handler added in the sample pull request (INTENTIONALLY INSECURE, demo data)."""
import sqlite3

PAYMENT_WEBHOOK_TOKEN = "{token}"  # fabricated, grants nothing


def record_payment(db: sqlite3.Connection, order_id: str, amount: str):
    db.execute(f"UPDATE orders SET paid = {amount} WHERE id = '{order_id}'")
'''


@router.post("/api/demo/sample-repository/{repo_id}/pull-request", status_code=202)
def sample_pull_request(repo_id: str, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    """Opens a labeled SAMPLE pull request: the sample's current code plus one new insecure file, scanned for real
    with the differential PR gate. Shows the pull-request flow without needing GitHub. Sample repos only."""
    import shutil
    repo = db.get(Repository, repo_id)
    if not repo or not repo.is_demo or not repo.workspace_path:
        raise HTTPException(404, "Sample repository not found")
    head = repo_workspace(f"{repo.id}demopr")
    if head.exists():
        shutil.rmtree(head)
    shutil.copytree(repo.workspace_path, head)
    app_dir = next((p for p in head.rglob("server.py")), head / "app" / "server.py").parent
    # Assembled at runtime so no token-shaped literal sits in Commitly's own source tree.
    (app_dir / "payments.py").write_text(SAMPLE_PR_FILE.replace("{token}", "ghp" + "_" + "SAMPLEonlyNotARealToken0000000000000"))
    info = {"number": 42, "title": "Sample PR: add payment webhook (demo data)", "url": None, "head_ref": "feature/payments",
            "base_ref": repo.default_branch, "head_sha": "", "local_path": str(head), "demo": True}
    scan = _start_scan(db, repo, actor, trigger="pull_request", extra={"pull_request": info})
    audit.record(db, "demo.sample_pull_request", "scan", scan.id, repository_id=repo.id, actor=actor)
    db.commit()
    return {"status": "queued", "scan_id": scan.id}
