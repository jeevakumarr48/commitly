# SentinelForge

AI-assisted Secure SDLC platform. It orchestrates open-source scanners and adds the intelligence layer on top:

**scan → normalize → correlate → risk-score → explain → remediate → policy → release decision → audit**

Everything runs locally and free: SQLite, open-source scanners, and a deterministic rule-based analyst. The Claude API is optional.

## Quick start

Requires Python 3.11+ and Node 20+.

```bash
# 1. Backend: http://localhost:8000 (Swagger UI at /docs)
cd backend
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env             # macOS/Linux: cp .env.example .env
uvicorn app.main:app --port 8000

# 2. Frontend: http://localhost:3000 (second terminal)
cd frontend
npm install
npm run dev
```

Open http://localhost:3000 and click **Load sample repository (demo data)**, or upload your own ZIP.
The five-minute demo script is in [docs/DEMO.md](docs/DEMO.md).

## Scanners (optional, free)
SentinelForge runs whichever scanners are on `PATH`. Missing ones show as **unavailable** and are never faked.
See **Settings → Scanners** or `GET /api/scanners`.

| Scanner | Purpose | Install |
|---|---|---|
| Semgrep | SAST | `pip install semgrep` (on Windows, use WSL if native install fails) |
| Checkov | IaC | `pip install checkov` |
| Gitleaks | Secrets | Release binary from github.com/gitleaks/gitleaks/releases |
| Trivy | Dependencies, container images | Release binary from github.com/aquasecurity/trivy/releases (downloads its vulnerability DB on first run) |
| Syft | SBOM (CycloneDX + SPDX) | Release binary from github.com/anchore/syft/releases |

A binary that isn't on `PATH` can be set with `SF_SCANNER_BIN_<NAME>`, for example `SF_SCANNER_BIN_GITLEAKS=C:\tools\gitleaks.exe`.
Semgrep uses the bundled offline rules in `backend/rules/semgrep`, with no account or network needed. `SF_SEMGREP_CONFIG=auto` uses the registry instead.

## Configuration
All settings are `SF_*` environment variables. See `backend/.env.example`. `.env` is git-ignored.

| Variable | Default | Purpose |
|---|---|---|
| `SF_DATABASE_URL` | `sqlite:///./sentinelforge.db` | Use `postgresql+psycopg://…` for Postgres (after `pip install psycopg[binary]`) |
| `SF_ENABLED_SCANNERS` | all five | Comma list to enable or disable adapters |
| `SF_SCAN_TIMEOUT_SECONDS` | 300 | Per-scanner timeout |
| `SF_MAX_CONCURRENT_SCANS` | 1 | Background worker pool size (laptop friendly) |
| `SF_MAX_UPLOAD_MB` / `SF_MAX_EXTRACTED_MB` | 50 / 300 | Upload and zip-bomb limits |
| `SF_ANTHROPIC_API_KEY` | empty | Enables the Claude provider. Without it the rule-based analyst is used. **Claude Pro does not include API credits.** |
| `SF_ANTHROPIC_MODEL` / `SF_ANTHROPIC_EFFORT` | `claude-opus-5-5` / `low` | Model and effort for the optional provider |
| `SF_RISK_WEIGHTS` | empty | JSON overrides for risk weights (`backend/app/engine/risk.py`) |

## What is real, what is not

| Status | Capability |
|---|---|
| **Implemented and tested** | ZIP upload with traversal, symlink and zip-bomb protection; 5 scanner adapters; background orchestration with timeouts; normalization; cross-scanner dedup; auto-resolve on rescan; explainable risk scoring; rule-based AI analyst; mechanical patch suggestions with static validation; SBOM, dependency inventory and diff; policy engine with simulation; release readiness; audit log with CSV/JSON export; labeled demo data |
| **Implemented, not verified end-to-end here** | Claude provider (unit-tested with a mocked client; needs your API key for a live run); GitHub repo clone (no live clone tested); `trivy image` container scans (adapter written, no image scanned in testing); Dockerfiles and GitHub Actions CI (written, not built/run) |
| **Not implemented (planned)** | Pull-request webhook gate, local LLM provider, multi-user auth and RBAC (single local operator for now), Alembic migrations |

## Tests
```bash
cd backend && python -m pytest -q        # 39 tests; scanner-dependent tests skip when scanners are missing
cd frontend && npm test && npm run lint && npx tsc --noEmit && npm run build
```

## Layout
```
backend/app/
  api/          REST routers (repositories, scans, findings, supply chain, policies, audit, dashboard, demo)
  scanners/     adapter interface + Semgrep, Gitleaks, Trivy (fs + image), Checkov, Syft
  engine/       orchestrator, ingest (normalize + correlate), risk, policy, post-scan hook
  ai/           provider abstraction: rule_based (default), claude_provider (optional), context, validation
  workspace.py  secure extraction and clone      redaction.py  secret masking
backend/rules/semgrep/   offline SAST rules
frontend/src/            Next.js app (shadcn-style components in components/ui)
samples/                 intentionally vulnerable demo app + remediated variant builder
docs/                    ARCHITECTURE.md, DEMO.md, CHECKLIST.md
```
