# Definition of done

Verified on 2026-11-29 in a Linux build environment with all five scanners installed. It has not been run on Windows yet.

- [x] Frontend starts (`next build` + `next start`; pages screenshotted)
- [x] Backend starts (uvicorn; default policies seeded)
- [x] Database initializes (SQLite, `create_all`)
- [x] Repository registration works (GitHub URL registration; a live clone was not tested)
- [x] ZIP upload works securely (traversal, absolute path, symlink, zip-bomb and non-zip cases tested)
- [x] Available scanners execute (Semgrep, Gitleaks, Trivy, Checkov, Syft)
- [x] Scanner failures handled (unavailable, timeout, failed, each isolated; restart recovery)
- [x] Findings stored, normalized, duplicates identified
- [x] Risk scoring works (factors labeled evidence, context or inferred)
- [x] AI analysis works with the deterministic fallback (Claude path unit-tested with a mocked client only)
- [x] Remediation suggestions generated (exact diffs for mechanical fixes, otherwise illustrative)
- [x] SBOM generation works with Syft (CycloneDX and SPDX export)
- [x] Policy evaluation works; critical violations block release
- [x] Re-scanning updates posture (sample: blocked → warnings, 51 auto-resolved)
- [x] Dashboard shows backend data only
- [x] Audit history searchable and exportable
- [x] Important UI controls call real endpoints; unbuilt modules are labeled
- [x] Tests pass: backend 39/39, frontend 7/7, lint, typecheck, build
- [x] README with setup instructions
- [x] Reproducible 5-minute demo (docs/DEMO.md)

## Not done / not verified
- Docker images and GitHub Actions workflow: written, not built or run (no Docker daemon in the build environment)
- `trivy image` container scanning: implemented, not exercised against a real image
- PostgreSQL: models use portable types, but the app has not been run against Postgres
- Pull-request webhook gate, local LLM provider, multi-user auth/RBAC, Alembic migrations: not implemented
