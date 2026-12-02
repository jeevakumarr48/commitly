"""Concrete adapters. Each maps one open-source scanner's JSON into NormalizedFinding / Component."""
from __future__ import annotations

from pathlib import Path

from ..config import get_settings
from .base import (EXCLUDE_GLOBS, Component, NormalizedFinding, ParseResult, ScannerAdapter, cwe_list, load_json,
                   norm_severity, rel_path)

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"


class SemgrepAdapter(ScannerAdapter):
    name, binary = "semgrep", "semgrep"
    description = "SAST: code-level vulnerability patterns"
    install_hint = "Install with: pip install semgrep (Linux/macOS/WSL)."

    def version_args(self):
        return ["--version", "--disable-version-check"]  # without the flag Semgrep phones home and can stall ~30s

    def command(self, exe, src, out_dir):
        config = get_settings().semgrep_config or str(RULES_DIR / "semgrep")
        cmd = [exe, "scan", "--config", config, "--json", "--output", str(self.output_file(out_dir)),
               "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "30", "--max-target-bytes", "1000000", "--quiet"]
        for g in EXCLUDE_GLOBS:
            cmd += ["--exclude", g]
        return [*cmd, str(src)]

    def ok_exit_codes(self):
        return {0, 1}  # 1 = findings present

    def parse(self, raw, src, out_dir):
        data = load_json(raw)
        res = ParseResult()
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            sev = meta.get("commitly_severity") or extra.get("severity")
            res.findings.append(NormalizedFinding(
                scanner=self.name, rule_id=r["check_id"] if get_settings().semgrep_config else r["check_id"].rsplit(".", 1)[-1],
                category="secret" if meta.get("category") == "secret" else "sast",
                severity=norm_severity(sev), title=(extra.get("message") or r["check_id"]).split("\n")[0][:300],
                description=extra.get("message"), file_path=rel_path(r.get("path"), src),
                line=r.get("start", {}).get("line"), end_line=r.get("end", {}).get("line"),
                cwe=cwe_list(meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta.get("cwe")]),
                references=[x for x in (meta.get("references") or []) if isinstance(x, str)][:5],
                extra={"owasp": meta.get("owasp"), "confidence": meta.get("confidence"), "fix": extra.get("fix")},
            ))
        return res


class GitleaksAdapter(ScannerAdapter):
    name, binary = "gitleaks", "gitleaks"
    description = "Secret detection in source files"
    install_hint = "Download from https://github.com/gitleaks/gitleaks/releases"

    def version_args(self):
        return ["version"]

    def command(self, exe, src, out_dir):
        return [exe, "dir", str(src), "--report-format", "json", "--report-path", str(self.output_file(out_dir)),
                "--exit-code", "0", "--redact", "--no-banner", "--max-target-megabytes", "5", "--log-level", "error"]

    def parse(self, raw, src, out_dir):
        res = ParseResult()
        for r in load_json(raw) or []:
            res.findings.append(NormalizedFinding(
                scanner=self.name, rule_id=r.get("RuleID", "generic-secret"), category="secret", severity="high",
                severity_source="default", title=f"Exposed secret: {r.get('Description') or r.get('RuleID')}",
                description="A credential-like value was found committed in source. Rotate it and move it to a secret manager or environment variable.",
                file_path=rel_path(r.get("File"), src), line=r.get("StartLine"), end_line=r.get("EndLine"),
                cwe=["CWE-798"], extra={"entropy": r.get("Entropy"), "tags": r.get("Tags")},
            ))
        return res


class TrivyAdapter(ScannerAdapter):
    name, binary = "trivy", "trivy"
    description = "Dependency vulnerabilities (SCA) and package inventory"
    install_hint = "Download from https://github.com/aquasecurity/trivy/releases"

    def command(self, exe, src, out_dir):
        cmd = [exe, "fs", "--scanners", "vuln", "--list-all-pkgs", "--format", "json", "--output",
               str(self.output_file(out_dir)), "--quiet", "--timeout", "5m"]
        for g in EXCLUDE_GLOBS:
            cmd += ["--skip-dirs", f"**/{g}"]
        if get_settings().trivy_offline:
            cmd += ["--skip-db-update", "--offline-scan"]
        return [*cmd, str(src)]

    def parse(self, raw, src, out_dir):
        return parse_trivy(load_json(raw), src, self.name, category="dependency")


def parse_trivy(data: dict, src: Path | None, scanner: str, category: str) -> ParseResult:
    res = ParseResult()
    for target in data.get("Results", []) or []:
        manifest = target.get("Target")
        eco = target.get("Type")
        vulns_by_pkg: dict[tuple, int] = {}
        for v in target.get("Vulnerabilities", []) or []:
            key = (v.get("PkgName"), v.get("InstalledVersion"))
            vulns_by_pkg[key] = vulns_by_pkg.get(key, 0) + 1
            cvss = max((s.get("V3Score") or 0 for s in (v.get("CVSS") or {}).values()), default=None)
            res.findings.append(NormalizedFinding(
                scanner=scanner, rule_id=v["VulnerabilityID"], category=category, severity=norm_severity(v.get("Severity")),
                title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v['VulnerabilityID']}"[:300],
                description=(v.get("Description") or "")[:2000], file_path=manifest, cwe=cwe_list(v.get("CweIDs")),
                cve=v["VulnerabilityID"], package_name=v.get("PkgName"), package_version=v.get("InstalledVersion"),
                fixed_version=v.get("FixedVersion") or None, references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                extra={"ecosystem": eco, "cvss": cvss or None, "status": v.get("Status")},
            ))
        for p in target.get("Packages", []) or []:
            res.components.append(Component(
                name=p.get("Name"), version=p.get("Version"), ecosystem=eco, manifest_path=manifest,
                purl=(p.get("Identifier") or {}).get("PURL"), licenses=p.get("Licenses") or [],
                type="direct" if p.get("Relationship") == "direct" else p.get("Relationship")))
        res.artifacts.setdefault("vuln_counts", {})
        for (n, ver), c in vulns_by_pkg.items():
            res.artifacts["vuln_counts"][f"{n}@{ver}"] = c
    return res


# Checkov's open-source CLI reports no severity. This small, documented map covers common high-impact
# checks; everything else defaults to medium with severity_source="default".
IAC_SEVERITY_MAP = {
    "CKV_AWS_24": "high", "CKV_AWS_25": "high", "CKV_AWS_260": "high",  # 0.0.0.0/0 to SSH/RDP/HTTP
    "CKV_AWS_53": "high", "CKV_AWS_54": "high", "CKV_AWS_55": "high", "CKV_AWS_56": "high",  # S3 public access
    "CKV_AWS_20": "high", "CKV_AWS_57": "high",  # S3 public ACL read/write
    "CKV_AWS_19": "medium", "CKV_AWS_145": "low", "CKV_AWS_18": "low", "CKV_AWS_144": "low", "CKV_AWS_21": "low",
    "CKV_DOCKER_3": "medium", "CKV_DOCKER_2": "low", "CKV_K8S_16": "high", "CKV_K8S_20": "medium",
}


class TrivyImageAdapter(ScannerAdapter):
    """Container image scanning. Runs only for explicit container-scan jobs, never by default."""
    name, binary = "trivy-image", "trivy"
    description = "Container image vulnerabilities (OS + language packages)"
    install_hint = TrivyAdapter.install_hint

    def __init__(self, binary_path=None, image: str = ""):
        super().__init__(binary_path)
        self.image = image

    def command(self, exe, src, out_dir):
        cmd = [exe, "image", "--scanners", "vuln", "--format", "json", "--output", str(self.output_file(out_dir)), "--quiet", "--timeout", "8m"]
        if get_settings().trivy_offline:
            cmd += ["--skip-db-update", "--offline-scan"]
        return [*cmd, "--", self.image]

    def parse(self, raw, src, out_dir):
        return parse_trivy(load_json(raw), None, self.name, category="container")


class CheckovAdapter(ScannerAdapter):
    name, binary = "checkov", "checkov"
    description = "Infrastructure-as-code misconfigurations (Terraform, K8s, Dockerfile, CloudFormation)"
    install_hint = "Install with: pip install checkov."

    def command(self, exe, src, out_dir):
        return [exe, "-d", str(src), "-o", "json", "--output-file-path", str(out_dir), "--soft-fail", "--quiet",
                "--compact", "--skip-download", "--skip-path", "node_modules", "--skip-path", r"\.venv"]

    def output_file(self, out_dir):
        return out_dir / "results_json.json"

    def parse(self, raw, src, out_dir):
        data = load_json(raw)
        reports = data if isinstance(data, list) else [data]
        res = ParseResult()
        for rep in reports:
            for c in (rep.get("results") or {}).get("failed_checks", []):
                lr = c.get("file_line_range") or [None, None]
                sev = c.get("severity")
                mapped = IAC_SEVERITY_MAP.get(c["check_id"])
                res.findings.append(NormalizedFinding(
                    scanner=self.name, rule_id=c["check_id"], category="iac",
                    severity=norm_severity(sev or mapped),
                    severity_source="scanner" if sev else ("commitly_map" if mapped else "default"),
                    title=c.get("check_name") or c["check_id"], description=f"Resource {c.get('resource')} failed {c['check_id']}.",
                    file_path=rel_path((c.get("file_path") or "").lstrip("/"), src), line=lr[0], end_line=lr[1],
                    references=[c["guideline"]] if c.get("guideline") else [],
                    extra={"resource": c.get("resource"), "framework": rep.get("check_type")},
                ))
        return res


class SyftAdapter(ScannerAdapter):
    name, binary = "syft", "syft"
    description = "SBOM generation (CycloneDX + SPDX)"
    produces = "sbom"
    install_hint = "Download from https://github.com/anchore/syft/releases"

    def version_args(self):
        return ["version"]

    def command(self, exe, src, out_dir):
        return [exe, "scan", f"dir:{src}", "-q", "-o", f"cyclonedx-json={self.output_file(out_dir)}",
                "-o", f"spdx-json={out_dir / 'sbom.spdx.json'}"]

    def output_file(self, out_dir):
        return out_dir / "sbom.cdx.json"

    def parse(self, raw, src, out_dir):
        data = load_json(raw)
        res = ParseResult(artifacts={"cyclonedx": str(self.output_file(out_dir)), "spdx": str(out_dir / "sbom.spdx.json")})
        for c in data.get("components", []) or []:
            lic = []
            for l in c.get("licenses", []) or []:
                x = l.get("license") or {}
                if x.get("id") or x.get("name"):
                    lic.append(x.get("id") or x.get("name"))
                elif l.get("expression"):
                    lic.append(l["expression"])
            res.components.append(Component(name=c.get("name"), version=c.get("version"), type=c.get("type"),
                                            purl=c.get("purl"), licenses=lic))
        return res


ALL_ADAPTERS: dict[str, type[ScannerAdapter]] = {
    a.name: a for a in (SemgrepAdapter, GitleaksAdapter, TrivyAdapter, CheckovAdapter, SyftAdapter)
}


def get_adapters() -> list[ScannerAdapter]:
    s = get_settings()
    enabled = {x.strip() for x in s.enabled_scanners.split(",") if x.strip()}
    paths = s.scanner_paths()
    return [cls(paths.get(name)) for name, cls in ALL_ADAPTERS.items() if name in enabled]
