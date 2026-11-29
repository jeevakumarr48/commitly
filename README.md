# SentinelForge

AI-assisted Secure SDLC platform: scan → normalize → correlate → risk-score → explain → remediate → policy → release decision → audit.

> Status: **Phase 2 (repository + scanning)**. See `docs/CHECKLIST.md` for what is implemented, simulated, or planned.

## Quick start (Windows / macOS / Linux)

Requirements: Python 3.11+, Node 20+. No paid services, no cloud, no API key required.

```bash
# Backend (http://localhost:8000, Swagger at /docs)
cd backend
python -m venv .venv
.venv\Scripts\activate        # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env         # macOS/Linux: cp .env.example .env
uvicorn app.main:app --reload --port 8000

# Frontend (http://localhost:3000), in a second terminal
cd frontend
npm install
npm run dev
```

Tests: `cd backend && python -m pytest -q`

## Scanners (all optional, all free)
SentinelForge runs whichever scanners it finds on `PATH` and marks the rest **unavailable**; it never invents results.
Check what was detected under **Settings → Scanners** or `GET /api/scanners`.

| Scanner | Purpose | Install |
|---|---|---|
| Semgrep | SAST | `pip install semgrep` (Windows native support is newer; use WSL if it fails) |
| Checkov | IaC | `pip install checkov` |
| Gitleaks | Secrets | Release binary from github.com/gitleaks/gitleaks/releases |
| Trivy | Dependencies (SCA) | Release binary from github.com/aquasecurity/trivy/releases (downloads its vuln DB on first run) |
| Syft | SBOM | Release binary from github.com/anchore/syft/releases |

A binary that is not on `PATH` can be pointed to with `SF_SCANNER_BIN_<NAME>`, e.g. `SF_SCANNER_BIN_GITLEAKS=C:\tools\gitleaks.exe`.
Semgrep uses the bundled offline ruleset in `backend/rules/semgrep` (no account or network needed); set `SF_SEMGREP_CONFIG=auto` for the full registry.

**Isolation:** uploads are size-capped and extracted with path-traversal, symlink and zip-bomb protection. Git clones are shallow with hooks,
submodules and LFS disabled. Scanners run as argument arrays (no shell), with timeouts and a minimal environment. Repository code is never executed.
Identical sources are not rescanned (content hash); use **Full rescan** to force.

## Demo sample
`samples/vulnerable-shop` is an intentionally insecure app with planted, **fake** credentials. Zip it and upload it on the Repositories page.

## Layout
```
backend/   FastAPI + SQLAlchemy (SQLite default, PostgreSQL via SF_DATABASE_URL)
  app/models.py     all tables (repos, scans, findings, SBOM, policies, AI, patches, audit)
  app/api/          REST routers
frontend/  Next.js 16 + TypeScript + Tailwind 4, shadcn-style components in src/components/ui
```

## Configuration
All settings are `SF_*` environment variables (see `backend/.env.example`). `.env` is git-ignored.
`SF_ANTHROPIC_API_KEY` is optional: without it the deterministic rule-based analyst is used.
A Claude Pro subscription does **not** include API credits.
