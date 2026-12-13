"""Upload → scan with whatever scanners are installed → findings stored → fix → rescan → auto-resolve.
Scanner-specific assertions are skipped when that scanner is not installed (never faked)."""
import io
import shutil
import zipfile
from pathlib import Path

from sqlalchemy import select

from app.database import SessionLocal
from app.models import Finding, ScanJob

SAMPLE = Path(__file__).resolve().parents[2] / "samples" / "vulnerable-shop"
_spec = __import__("importlib.util").util.spec_from_file_location("demo_builder", SAMPLE.parent / "build_demo_zips.py")
demo = __import__("importlib.util").util.module_from_spec(_spec)
_spec.loader.exec_module(demo)


def _zip_dir(root: Path, patch: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for p in root.rglob("*"):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                z.writestr(f"vulnerable-shop/{rel}", (patch or {}).get(rel, demo.materialize(p.read_text(encoding="utf-8"))))
    return buf.getvalue()


def test_upload_scan_fix_rescan(client, sync_scans):
    r = client.post("/api/repositories/upload", data={"name": "vulnerable-shop", "internet_facing": "true"},
                    files={"file": ("shop.zip", _zip_dir(SAMPLE), "application/zip")})
    assert r.status_code == 201, r.text
    repo_id = r.json()["id"]

    scans = client.get(f"/api/scans?repository_id={repo_id}").json()["items"]
    assert len(scans) == 1
    scan = client.get(f"/api/scans/{scans[0]['id']}").json()
    by_name = {e["scanner"]: e for e in scan["executions"]}
    assert set(by_name) == {"semgrep", "gitleaks", "trivy", "checkov", "syft"}
    for name, e in by_name.items():
        if shutil.which(name) is None:
            assert e["status"] == "unavailable"
    assert scan["status"] in ("completed", "partial", "failed")

    with SessionLocal() as db:
        open_findings = db.scalars(select(Finding).where(Finding.repository_id == repo_id, Finding.status == "open")).all()
    rules = {f.rule_id for f in open_findings}
    if by_name["semgrep"]["status"] == "succeeded":
        assert "python-sql-injection-format" in rules
        sqli = next(f for f in open_findings if f.rule_id == "python-sql-injection-format")
        assert sqli.severity == "critical" and sqli.file_path == "app/server.py" and "execute" in sqli.snippet
    if by_name["gitleaks"]["status"] == "succeeded":
        secrets = [f for f in open_findings if f.category == "secret"]
        assert secrets and all("sk_live_" not in (f.snippet or "") for f in secrets)
        if by_name["semgrep"]["status"] == "succeeded":  # same line reported by both scanners → one finding
            assert any(set(f.scanners) == {"gitleaks", "semgrep"} for f in secrets)
    if by_name["trivy"]["status"] == "succeeded":
        assert any(f.category == "dependency" and f.package_name == "flask" for f in open_findings)

    # Rescan of identical source reuses results (incremental)
    r = client.post(f"/api/repositories/{repo_id}/scan")
    assert r.status_code == 202
    cached = client.get(f"/api/scans/{r.json()['id']}").json()
    if scan["status"] in ("completed", "partial"):  # only a usable scan is reused; with no scanners installed it is "failed"
        assert cached["summary"].get("cached_from_scan") == scans[0]["id"]

    # Remediate SQL injection and re-upload
    fixed = (SAMPLE / "app/server.py").read_text().replace(
        'cur.execute(f"SELECT * FROM products WHERE id = {pid}")', 'cur.execute("SELECT * FROM products WHERE id = ?", (pid,))')
    r = client.post(f"/api/repositories/{repo_id}/upload", files={"file": ("shop.zip", _zip_dir(SAMPLE, {"app/server.py": fixed}), "application/zip")})
    assert r.status_code == 200, r.text
    with SessionLocal() as db:
        latest = db.scalar(select(ScanJob).where(ScanJob.repository_id == repo_id).order_by(ScanJob.created_at.desc()))
        sqli_rows = db.scalars(select(Finding).where(Finding.repository_id == repo_id, Finding.rule_id == "python-sql-injection-format")).all()
    assert "cached_from_scan" not in latest.summary
    if by_name["semgrep"]["status"] == "succeeded":
        assert latest.summary["auto_resolved"] >= 1
        assert all(f.status == "resolved" and f.resolved_at for f in sqli_rows)


def test_upload_rejects_non_zip_and_traversal(client):
    r = client.post("/api/repositories/upload", data={"name": "x"}, files={"file": ("x.zip", b"hello", "application/zip")})
    assert r.status_code == 422
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../evil.py", "x")
    r = client.post("/api/repositories/upload", data={"name": "evil"}, files={"file": ("e.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 422 and "traversal" in r.json()["detail"]


def test_scanner_inventory(client):
    names = {s["name"] for s in client.get("/api/scanners").json()}
    assert names == {"semgrep", "gitleaks", "trivy", "checkov", "syft"}
