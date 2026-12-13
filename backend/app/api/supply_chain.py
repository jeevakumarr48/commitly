import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import current_actor
from ..engine.orchestrator import artifacts_dir
from ..models import Dependency, Finding, SBOMComponent, ScanJob
from .repositories import get_repo_or_404
from .scans import _start_scan

router = APIRouter(tags=["supply-chain"])
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._\-/:@]{0,250}$")  # registry/name:tag@sha256:… (no shell metacharacters)


def _latest_scan_with(db: Session, repo_id: str, model) -> ScanJob | None:
    sid = db.scalar(select(model.scan_id).where(model.repository_id == repo_id)
                    .join(ScanJob, ScanJob.id == model.scan_id).order_by(ScanJob.created_at.desc()).limit(1))
    return db.get(ScanJob, sid) if sid else None


def _classify(vulns: int, max_sev: str | None) -> str:
    if not vulns:
        return "none known"
    return {"critical": "critical", "high": "high"}.get(max_sev or "", "moderate")


@router.get("/api/sbom/{repo_id}")
def get_sbom(repo_id: str, db: Session = Depends(get_db)):
    """Dependency inventory (Trivy) + SBOM components (Syft) from the latest scan that produced them."""
    repo = get_repo_or_404(db, repo_id)
    dep_scan = _latest_scan_with(db, repo.id, Dependency)
    sbom_scan = _latest_scan_with(db, repo.id, SBOMComponent)
    sev_by_pkg = {}
    for name, ver, sev in db.execute(select(Finding.package_name, Finding.package_version, Finding.severity)
                                     .where(Finding.repository_id == repo.id, Finding.category == "dependency", Finding.status == "open")):
        order = ["info", "low", "medium", "high", "critical"]
        k = (name, ver)
        sev_by_pkg[k] = max(sev_by_pkg.get(k, "info"), sev, key=order.index)
    deps = []
    if dep_scan:
        for d in db.scalars(select(Dependency).where(Dependency.scan_id == dep_scan.id).order_by(Dependency.vulnerability_count.desc(), Dependency.name)):
            deps.append({"name": d.name, "version": d.version, "ecosystem": d.ecosystem, "license": d.license, "manifest": d.manifest_path,
                         "direct": d.direct, "vulnerabilities": d.vulnerability_count, "source": d.source,
                         "risk": _classify(d.vulnerability_count, sev_by_pkg.get((d.name, d.version)))})
    comps = []
    if sbom_scan:
        comps = [{"name": c.name, "version": c.version, "type": c.type, "purl": c.purl, "licenses": c.licenses or []}
                 for c in db.scalars(select(SBOMComponent).where(SBOMComponent.scan_id == sbom_scan.id).order_by(SBOMComponent.name))]
    licenses = {}
    for c in comps:
        for lic in c["licenses"] or ["unknown"]:
            licenses[lic] = licenses.get(lic, 0) + 1
    exports = (sbom_scan.summary or {}).get("artifacts", {}) if sbom_scan else {}
    return {"repository_id": repo.id, "dependency_scan_id": dep_scan.id if dep_scan else None,
            "sbom_scan_id": sbom_scan.id if sbom_scan else None, "sbom_available": bool(sbom_scan),
            "exports": {k: bool(v) and Path(v).is_file() for k, v in exports.items()},
            "dependencies": deps, "components": comps, "license_summary": dict(sorted(licenses.items(), key=lambda x: -x[1])),
            "vulnerable_dependencies": sum(1 for d in deps if d["vulnerabilities"])}


@router.get("/api/repositories/{repo_id}/licenses")
def license_report(repo_id: str, db: Session = Depends(get_db)):
    """License compliance for the latest dependency inventory: SPDX ids, obligation category, coverage, open findings."""
    from ..engine.licenses import report
    repo = get_repo_or_404(db, repo_id)
    scan = _latest_scan_with(db, repo.id, Dependency)
    rows = []
    if scan:
        rows = [{"name": d.name, "version": d.version, "ecosystem": d.ecosystem, "manifest": d.manifest_path, "direct": d.direct,
                 "license": d.license} for d in db.scalars(select(Dependency).where(Dependency.scan_id == scan.id))]
    else:
        scan = _latest_scan_with(db, repo.id, SBOMComponent)
        if scan:
            rows = [{"name": c.name, "version": c.version, "ecosystem": None, "manifest": None, "direct": None,
                     "license": ", ".join(c.licenses or []) or None}
                    for c in db.scalars(select(SBOMComponent).where(SBOMComponent.scan_id == scan.id, SBOMComponent.type == "library"))]
    findings = {(f.package_name, f.file_path): f.id for f in db.scalars(select(Finding).where(
        Finding.repository_id == repo.id, Finding.category == "license", Finding.status == "open"))}
    rep = report(rows)
    for p in rep["packages"]:
        p["finding_id"] = findings.get((p["name"], p["manifest"]))
    lic = ((scan.summary or {}).get("licenses") or {}) if scan else {}
    return {"repository_id": repo.id, "scan_id": scan.id if scan else None, "available": bool(rows),
            "registry_lookup": bool(lic.get("lookup_enabled")), "registry_filled": lic.get("registry_filled", 0),
            "open_findings": len(findings), **rep}


@router.get("/api/sbom/{repo_id}/export")
def export_sbom(repo_id: str, format: str = Query("cyclonedx", pattern="^(cyclonedx|spdx)$"), db: Session = Depends(get_db)):
    repo = get_repo_or_404(db, repo_id)
    scan = _latest_scan_with(db, repo.id, SBOMComponent)
    path = ((scan.summary or {}).get("artifacts", {}) if scan else {}).get(format)
    if not path:
        raise HTTPException(404, "No SBOM available. Install Syft and run a scan.")
    p = Path(path).resolve()
    if not p.is_relative_to(artifacts_dir(scan.id)) or not p.is_file():
        raise HTTPException(404, "SBOM file no longer on disk; rescan to regenerate")
    return FileResponse(p, media_type="application/json", filename=f"{repo.name}-sbom.{'cdx' if format == 'cyclonedx' else 'spdx'}.json")


@router.get("/api/repositories/{repo_id}/dependency-changes")
def dependency_changes(repo_id: str, db: Session = Depends(get_db)):
    """Added / removed / changed packages between the two most recent scans with a dependency inventory."""
    repo = get_repo_or_404(db, repo_id)
    scans = db.scalars(select(Dependency.scan_id).where(Dependency.repository_id == repo.id).join(ScanJob, ScanJob.id == Dependency.scan_id)
                       .group_by(Dependency.scan_id).order_by(func.max(ScanJob.created_at).desc()).limit(2)).all()
    if len(scans) < 2:
        return {"available": False, "reason": "Needs two scans with a dependency inventory", "added": [], "removed": [], "changed": []}
    def inv(sid):
        return {(d.ecosystem, d.name): d.version for d in db.scalars(select(Dependency).where(Dependency.scan_id == sid))}
    new, old = inv(scans[0]), inv(scans[1])
    return {"available": True, "from_scan": scans[1], "to_scan": scans[0],
            "added": [{"ecosystem": k[0], "name": k[1], "version": v} for k, v in new.items() if k not in old],
            "removed": [{"ecosystem": k[0], "name": k[1], "version": v} for k, v in old.items() if k not in new],
            "changed": [{"ecosystem": k[0], "name": k[1], "from": old[k], "to": v} for k, v in new.items() if k in old and old[k] != v]}


class ContainerScanRequest(BaseModel):
    image: str = Field(min_length=1, max_length=250)


@router.post("/api/repositories/{repo_id}/container-scan", status_code=202)
def container_scan(repo_id: str, body: ContainerScanRequest, db: Session = Depends(get_db), actor: str = Depends(current_actor)):
    if not IMAGE_RE.match(body.image) or body.image.startswith("-"):
        raise HTTPException(422, "Invalid image reference")
    repo = get_repo_or_404(db, repo_id)
    scan = _start_scan(db, repo, actor, trigger="container", extra={"image": body.image})
    return {"id": scan.id, "status": scan.status, "image": body.image}
