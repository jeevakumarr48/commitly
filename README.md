# SentinelForge

AI-assisted Secure SDLC platform: scan → normalize → correlate → risk-score → explain → remediate → policy → release decision → audit.

> Status: **Phase 1 (foundation)**. See `docs/CHECKLIST.md` for what is implemented, simulated, or planned.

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
