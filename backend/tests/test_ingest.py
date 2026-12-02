"""Normalization + correlation: same issue merges across scanners; unrelated issues stay separate."""
from app.engine.ingest import correlate
from app.redaction import redact
from app.scanners.adapters import CheckovAdapter, GitleaksAdapter, SemgrepAdapter, parse_trivy
from app.scanners.base import NormalizedFinding


def _src(tmp_path):
    (tmp_path / "cfg.py").write_text('A = 1\nTOKEN = "abc123secretvalue"\nB = 2\nPASSWORD = "hunter2hunter2"\n')
    (tmp_path / "db.py").write_text('cur.execute(f"SELECT {x}")\ncur.execute(f"SELECT {y}")\n')
    return tmp_path


def test_secret_reported_by_two_scanners_merges(tmp_path):
    src = _src(tmp_path)
    gl = NormalizedFinding("gitleaks", "generic-api-key", "secret", "high", "Exposed secret", file_path="cfg.py", line=2)
    sg = NormalizedFinding("semgrep", "python-hardcoded-password", "secret", "medium", "Hardcoded", file_path="cfg.py", line=2)
    other = NormalizedFinding("semgrep", "python-hardcoded-password", "secret", "medium", "Hardcoded", file_path="cfg.py", line=4)
    groups = correlate("r1", src, [gl, sg, other])
    assert len(groups) == 2
    merged = next(g for g in groups.values() if len(g.members) == 2)
    assert merged.primary().scanner == "gitleaks" and merged.severity() == "high"


def test_same_rule_different_lines_stay_separate(tmp_path):
    src = _src(tmp_path)
    a = NormalizedFinding("semgrep", "sqli", "sast", "critical", "SQLi", file_path="db.py", line=1, cwe=["CWE-89"])
    b = NormalizedFinding("semgrep", "sqli", "sast", "critical", "SQLi", file_path="db.py", line=2, cwe=["CWE-89"])
    assert len(correlate("r1", src, [a, b])) == 2


def test_fingerprint_survives_line_shift(tmp_path):
    (tmp_path / "db.py").write_text('cur.execute(f"SELECT {x}")\n')
    f1 = NormalizedFinding("semgrep", "sqli", "sast", "critical", "SQLi", file_path="db.py", line=1, cwe=["CWE-89"])
    fp1 = next(iter(correlate("r1", tmp_path, [f1])))
    (tmp_path / "db.py").write_text('# comment\n\ncur.execute(f"SELECT {x}")\n')
    f2 = NormalizedFinding("semgrep", "sqli", "sast", "critical", "SQLi", file_path="db.py", line=3, cwe=["CWE-89"])
    assert next(iter(correlate("r1", tmp_path, [f2]))) == fp1


def test_dependency_findings_keyed_by_cve_and_package(tmp_path):
    data = {"Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "flask", "InstalledVersion": "0.12", "Severity": "HIGH", "FixedVersion": "1.0"},
        {"VulnerabilityID": "CVE-1", "PkgName": "flask", "InstalledVersion": "0.12", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-2", "PkgName": "flask", "InstalledVersion": "0.12", "Severity": "MEDIUM"}],
        "Packages": [{"Name": "flask", "Version": "0.12", "Licenses": ["BSD-3-Clause"]}]}]}
    res = parse_trivy(data, tmp_path, "trivy", "dependency")
    assert len(res.findings) == 3 and res.components[0].licenses == ["BSD-3-Clause"]
    assert len(correlate("r1", tmp_path, res.findings)) == 2


def test_semgrep_parser(tmp_path):
    raw = '{"results":[{"check_id":"rules.semgrep.python-sql-injection-format","path":"%s/db.py","start":{"line":1},"end":{"line":1},' \
          '"extra":{"message":"SQLi","severity":"ERROR","metadata":{"cwe":["CWE-89: SQL Injection"],"commitly_severity":"critical"}}}],"errors":[]}' % tmp_path
    f = SemgrepAdapter().parse(raw, tmp_path, tmp_path).findings[0]
    assert (f.rule_id, f.severity, f.cwe, f.file_path) == ("python-sql-injection-format", "critical", ["CWE-89"], "db.py")


def test_gitleaks_and_checkov_parsers(tmp_path):
    gl = GitleaksAdapter().parse(f'[{{"RuleID":"github-pat","File":"{tmp_path}/c.py","StartLine":3,"EndLine":3,"Secret":"REDACTED"}}]', tmp_path, tmp_path)
    assert gl.findings[0].category == "secret" and gl.findings[0].file_path == "c.py"
    ck = CheckovAdapter().parse('[{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_24","check_name":"SSH open",'
                                '"file_path":"/infra/main.tf","file_line_range":[14,22],"resource":"aws_security_group.web","severity":null}]}}]',
                                tmp_path, tmp_path)
    f = ck.findings[0]
    assert (f.severity, f.severity_source, f.file_path) == ("high", "commitly_map", "infra/main.tf")


def test_redaction():
    assert "ghp_" not in redact("token ghp_" + "a" * 36)
    assert redact('password = "hunter2hunter2"') == 'password = "[REDACTED]"'


def test_same_cve_in_two_packages_in_one_scan(client, sync_scans):
    """Regression: pygoat has one CVE reported for two packages; ingest crashed on the unique identifier."""
    import io, zipfile
    from app.database import SessionLocal
    from app.engine import ingest
    from app.models import Repository, ScanJob
    from app.scanners.base import NormalizedFinding
    from pathlib import Path
    with SessionLocal() as db:
        repo = Repository(name="dup-cve", source_type="zip")
        db.add(repo); db.flush()
        scan = ScanJob(repository_id=repo.id, trigger="manual")
        db.add(scan); db.flush()
        mk = lambda pkg: NormalizedFinding(scanner="trivy", rule_id=f"CVE-2099-0001:{pkg}", title="t", severity="high", category="dependency",
                                           file_path="requirements.txt", cve="CVE-2099-0001", package_name=pkg, package_version="1.0")
        stats = ingest.persist(db, repo, scan, Path("."), [mk("a"), mk("b")], {"trivy"})
        db.commit()
        assert stats["unique_findings"] == 2
