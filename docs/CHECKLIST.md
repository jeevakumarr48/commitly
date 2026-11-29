# Implementation checklist

Legend: [x] implemented and verified · [~] partial · [ ] not started

## Phase 1 — Foundation
- [x] FastAPI app, settings via env, centralized error handler, CORS allow-list
- [x] SQLAlchemy models for all MVP tables (SQLite, Postgres-compatible types)
- [x] Repository register/list/get/update/delete with validation + audit entries
- [x] Dashboard overview computed from DB (no hardcoded metrics)
- [x] Audit log search, pagination, CSV/JSON export
- [x] Next.js shell: 9-section nav, overview, repositories, repo detail, audit, settings
- [x] Unbuilt modules show an explicit "not implemented yet" screen (no fake data)
- [x] Backend tests passing · frontend typecheck, lint, production build passing

## Phase 2 — Repository & scanning
- [x] Secure ZIP upload (size caps, traversal/absolute-path rejection, symlink skip, zip-bomb streaming cap) — tested
- [~] Shallow git clone for GitHub repos (hooks/submodules/LFS off) — implemented, not yet tested against a live repo
- [x] Scanner adapters: Semgrep, Gitleaks, Trivy, Checkov, Syft with availability detection — all 5 verified on the sample repo
- [x] Bounded background orchestrator (thread pool, per-scanner timeout, failure isolation, restart recovery)
- [x] Raw result storage (redacted, 2 MB cap) + "Raw output" viewer
- [x] Normalized schema + fingerprints; cross-scanner merge (Gitleaks+Semgrep same line → 1 finding) — tested
- [x] Auto-resolve on rescan only when the reporting scanner succeeded; reopen on regression — tested
- [x] Incremental: unchanged source reuses previous results; Full rescan forces
- [x] UI: Upload ZIP, Upload new version, Run scan / Full rescan, live status polling, scan history, Settings → Scanners
- Verified: 23 backend tests pass (E2E upload → scan → fix → rescan with real scanners); live run on sample: 69 raw → 67 unique

## Phase 3 — Intelligence
- [ ] Findings API + UI, explainable risk scoring
- [ ] AI provider abstraction: rule-based (default), Claude (optional)

## Phase 4–8
- [ ] Remediation patches, SBOM, dependency diff
- [ ] Policy engine, release readiness
- [ ] Sample vulnerable repo, E2E test, demo script

## Postponed (post-MVP)
Full GitHub App, local LLM provider, Alembic migrations, multi-tenant RBAC.
