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
- [x] Backend tests: 4 passing · frontend typecheck, lint, production build passing

## Phase 2 — Repository & scanning
- [ ] Secure ZIP upload (size limits, path traversal, symlink rejection)
- [ ] Shallow git clone for GitHub repos (no hooks, no script execution)
- [ ] Scanner adapters: Semgrep, Gitleaks, Trivy, Checkov, Syft (availability detection)
- [ ] Bounded background orchestrator with timeouts, per-scanner failure isolation
- [ ] Raw result storage with secret redaction

## Phase 3 — Intelligence
- [ ] Normalization, fingerprint dedup, explainable risk scoring
- [ ] AI provider abstraction: rule-based (default), Claude (optional)

## Phase 4–8
- [ ] Remediation patches, SBOM, dependency diff
- [ ] Policy engine, release readiness
- [ ] Sample vulnerable repo, E2E test, demo script

## Postponed (post-MVP)
Full GitHub App, local LLM provider, Alembic migrations, multi-tenant RBAC.
