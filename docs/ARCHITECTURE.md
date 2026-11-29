# Architecture

```
Browser (Next.js) ──REST/JSON──▶ FastAPI ──▶ SQLAlchemy ──▶ SQLite (Postgres optional)
                                   │
                                   ├─ ThreadPool (size SF_MAX_CONCURRENT_SCANS)
                                   │    └─ Orchestrator ─▶ adapters ─▶ subprocess (argv list, no shell, timeout, minimal env)
                                   │                         Semgrep · Gitleaks · Trivy · Checkov · Syft
                                   │       └─ ingest: normalize ▶ fingerprint ▶ correlate ▶ persist ▶ auto-resolve
                                   │       └─ post_scan: risk.rescore ▶ policy.evaluate_release
                                   └─ AI service (on request only) ─▶ rule_based │ claude (optional) ─▶ Pydantic validation
```

## Data flow for one scan
1. **Workspace.** A ZIP is streamed to disk with a size cap and extracted with rejection of absolute paths and `..`, skipping of symlinks, and a running byte cap (zip-bomb defence). Git repos are shallow-cloned with hooks, submodules and LFS disabled. Repository code is never executed.
2. **Incremental.** A content hash of the source is compared with the last completed scan. If unchanged, results are reused (`Full rescan` forces).
3. **Adapters.** Each scanner writes JSON to a per-scan artifact folder. Failures, timeouts and missing binaries are recorded per scanner and never stop the others. Raw output is stored after secret redaction, capped at 2 MB.
4. **Normalization.** Every result becomes a `NormalizedFinding` (scanner, rule, category, severity, file, line, CWE, CVE, package…).
5. **Correlation.** Fingerprints use the hash of the *code line content*, not line numbers, so findings survive unrelated edits. Secrets key on file + line (Gitleaks and Semgrep merge), SAST on CWE + file + line, dependencies on CVE + package + version + manifest, IaC on rule + resource.
6. **Lifecycle.** New, reopened (regression) and auto-resolved findings are audited. A finding is auto-resolved only if every scanner that reported it ran successfully in the new scan.
7. **Risk.** `engine/risk.py` adds weighted factors labeled `evidence` (scanner-observed), `context` (user-declared) or `inferred` (reasoning). Reachability is explicitly *not analyzed*.
8. **Policy.** `engine/policy.py` evaluates enabled policies deterministically and stores a `ReleaseEvaluation` with one `PolicyDecision` (evidence + finding ids) per policy. A blocking failure caps the readiness score below 40.

## AI safety design
* Analysis runs only when a user asks, and is cached by a hash of provider + model + context.
* Context is minimal: finding fields, a redacted snippet of up to 15 lines, manifest names and repo flags. No whole files or repositories.
* Repository-derived text is sent inside `<untrusted_repository_evidence>`; the system prompt says to treat it as data only.
* Output must match a JSON schema (structured outputs) and is validated again with Pydantic. Refusals, truncation and malformed output fall back to the rule-based engine.
* AI never changes finding status, policies or release decisions. Patches are never applied; model-generated patches are capped at 70% confidence.

## Database
Tables: users, teams, repositories, scan_jobs, scanner_executions, scanner_results, vulnerabilities, findings, dependencies,
sbom_components, policies, release_evaluations, policy_decisions, ai_analyses, suggested_patches, patch_validations, audit_logs, notifications.
Users, teams and notifications exist in the schema but have no UI yet (single local operator in the MVP).
