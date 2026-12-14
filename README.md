# Commitly

[![CI](https://github.com/jeevakumarr48/commitly/actions/workflows/ci.yml/badge.svg)](https://github.com/jeevakumarr48/commitly/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Next.js 16](https://img.shields.io/badge/Next.js-16-black)
![Tests](https://img.shields.io/badge/tests-127%20passing-brightgreen)
![Cost](https://img.shields.io/badge/cost-%240%20·%20self--hosted-0b7a4b)

**Demo video (4 min):** [![Watch the Commitly demo on YouTube](https://img.youtube.com/vi/S3QzLMFdIOY/hqdefault.jpg)](https://youtu.be/S3QzLMFdIOY)  
https://youtu.be/S3QzLMFdIOY

**Live demo:** https://commitly-k4z4.onrender.com (no install needed; free host, so the first load can take about a minute while it wakes up). It shows the labeled sample app and its sample pull request, scanned by the real scanners when the demo was built; new scans are off because the free host has 512 MB ([deploy/render](deploy/render/Dockerfile)). Run your own in one command: `docker build -t commitly . && docker run -p 7860:7860 commitly` ([docs/DEPLOY.md](docs/DEPLOY.md)).

**Real-time Secure SDLC platform.** Commitly runs the open-source scanners teams already trust, turns their output into one deduplicated, risk-ranked list, and gives every commit, pull request and release a clear, explainable **ship / don't ship** decision, live.

![Commitly: load a project, watch five scanners stream in live, the release is blocked, a pull request is caught by the gate, and findings map to the OWASP Top 10](docs/img/demo.gif)

```
commit / PR / upload ─▶ scan (5 scanners) ─▶ normalize ─▶ correlate ─▶ risk-score ─▶ policy gate ─▶ decision
         ▲                      │ live events (SSE) to every open dashboard                         │
         └──── fix ◀── explain + suggested patch (AI, optional) ◀──────────────── audit trail ◀────┘
```

| Lifecycle stage | What Commitly does |
|---|---|
| **Code** | SAST (Semgrep) and secret detection (Gitleaks + Semgrep), correlated into one finding |
| **Build** | Dependency CVEs (Trivy), SBOM in CycloneDX and SPDX (Syft), **license compliance gate** (SPDX, copyleft and proprietary detection) |
| **Infrastructure** | Terraform, Dockerfile and Kubernetes misconfigurations (Checkov) |
| **Pull request** | Signed GitHub webhook or GitHub Action. **Differential gate:** only issues the PR *introduces* can fail it. Result posted back as a commit status and as SARIF for code scanning |
| **Release** | Deterministic policies decide Ready / Warnings / Blocked, each decision linked to its evidence |
| **Operate** | Live dashboard, auto-resolve on rescan, security score trend, audit log export |
| **Before the commit** | Pre-commit hook blocks staged secrets and critical/high flaws in about 2 seconds |
| **Comply** | Findings mapped to the OWASP Top 10 (2021) and CWE Top 25, exportable report |

| Overview | Auto-fix | Pull-request gate | OWASP compliance | License compliance |
|---|---|---|---|---|
| ![Overview](docs/img/overview.jpg) | ![Auto-fix](docs/img/autofix.jpg) | ![PR gate](docs/img/pr.jpg) | ![Compliance](docs/img/compliance.jpg) | ![Licenses](docs/img/licenses.jpg) |

## Highlights

- **Real time:** every scan streams progress over Server-Sent Events. Each scanner's result appears the moment it finishes, and the release or PR gate decision pops up as a notification on every open dashboard. Median server-to-browser latency is 0.7 ms on localhost (`benchmarks/run_latency.py`).
- **Continuous:** scans run on every push to the default branch and on every pull request (opened or updated). A reusable GitHub Action (`action.yml`) runs Commitly inside CI with no server needed.
- **Fast:** a full five-scanner scan of the sample takes about 5 s. A rescan of unchanged code reuses results via a content hash (0.04 s). **Incremental PR scans** run only on the files a PR changed and skip scanners whose inputs did not change: 4.9× faster on OWASP pygoat with identical findings and gate result (`benchmarks/run_incremental.py`).
- **One-click auto-fix:** upgrades vulnerable packages to the lowest version that is actually clean (re-checked against Trivy's database, so it never trades old CVEs for new ones) and applies exact rewrites for known-safe patterns. Preview the diff, download it as a patch, **verify it by a real rescan**, or open a GitHub pull request. On pygoat: 597 findings cleared, 0 introduced (`benchmarks/run_autofix.py`). Secrets and design-level issues are never edited, only listed. Nothing is ever merged.
- **Security trends:** score after every scan, findings introduced vs fixed per day or week, and mean time to fix overall and by severity, on the Overview and every repository page.
- **Scalable:** a configurable in-process worker pool, or **separate worker processes** (`python -m app.worker`, `SF_WORKER_MODE=external`) that claim scans from a database queue atomically, on one machine or several. 12 scans with 4 worker processes: 28.1 scans/min, 0 failures, and every live event still reached the dashboard (`benchmarks/run_workers.py`).
- **Reachability-aware:** a vulnerable package your code actually imports ranks higher, and a direct dependency nothing imports ranks lower. It is never hidden. On pygoat this moved 52 of 203 critical/high dependency findings down (`benchmarks/run_insights.py`).
- **License compliance:** every dependency license is normalized to SPDX and classified (permissive, weak/strong/network copyleft, source-available, proprietary). AGPL, SSPL, source-available and proprietary packages block the release, GPL needs approval, and a PR that adds one fails the gate. Optional free lookups on PyPI and npm raise license coverage on OWASP pygoat from 0% to 100% in 2.5 s (`benchmarks/run_licenses.py`).
- **Secrets in git history:** deleting a key from the code does not un-leak it. One click runs Gitleaks over the last 500 commits and lists each secret as *deleted, still leaked* (rotate it) or *still in the code*. Values are redacted and never stored. The bundled sample comes with a small labeled history that shows the classic case: a token committed, then deleted.
- **Release report:** one Markdown file per release with the verdict, every policy decision and its version, the scan and scanner versions behind it, the issues to fix first, risky licenses and history secrets, ending with a SHA-256 of its contents. Attach it to a GitHub release or a change ticket.
- **Slack and webhook alerts:** a message when a release changes verdict or a pull request fails its gate, never on every scan. Free Slack incoming webhooks or any https endpoint, optionally HMAC-signed. Names, verdicts, counts and reasons only; no code or secret values.
- **Compliance:** every finding is mapped to the OWASP Top 10 (2021) and CWE Top 25 (2024), with an exportable HTML report.
- **Pre-commit hook:** `python -m app.cli install-hook` blocks commits that add secrets or critical/high flaws, scanning only the staged content (2.6 s for all 462 files of pygoat).
- **Secure by design:**
  - Optional API keys with admin and viewer roles.
  - HMAC-verified webhooks with replay protection.
  - Hardened ZIP extraction: traversal, symlink and zip-bomb protection.
  - Repository code is never executed.
  - Secrets are redacted before storage.
  - AI input is treated as untrusted and AI output is schema-validated.
  - Nothing is ever committed automatically.

  See [docs/SECURITY_PRIVACY.md](docs/SECURITY_PRIVACY.md).
- **How it works, in plain language:** [docs/FLOW.md](docs/FLOW.md).
- **Zero cost, offline capable:** SQLite, open-source scanners and a deterministic rule-based analyst. The Claude API is optional ([docs/AI_DISCLOSURE.md](docs/AI_DISCLOSURE.md)).

## Quick start (about 10 minutes)

Requires Python 3.11+, Node 20+ and Git.

```bash
# 1. Backend → http://localhost:8000  (interactive API docs at /docs)
cd backend
python -m venv .venv
.venv\Scripts\activate              # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env               # macOS/Linux: cp .env.example .env
python -m uvicorn app.main:app --port 8000

# 2. Frontend → http://localhost:3000  (second terminal)
cd frontend
npm install
npm run build && npm start           # or: npm run dev
```

Open http://localhost:3000 and click **Load sample repository (demo data)**. Watch the scan stream in, then try **Open sample PR** and **Apply sample fixes**. The five-minute demo script is in [docs/DEMO.md](docs/DEMO.md).

Docker alternative: the all-in-one image (`docker build -t commitly . && docker run -p 7860:7860 commitly`, see [docs/DEPLOY.md](docs/DEPLOY.md)), or `docker compose up --build` for separate API and dashboard containers.

### Scanners (free; install the ones you want)

Commitly runs whichever scanners are on `PATH`. Missing ones show as **unavailable** and are never faked (**Settings → Scanners**).

| Scanner | Purpose | Install |
|---|---|---|
| Semgrep | SAST | `pip install semgrep` (on Windows, WSL is more reliable) |
| Checkov | IaC | `pip install checkov` |
| Gitleaks | Secrets | Release binary from github.com/gitleaks/gitleaks/releases |
| Trivy | Dependencies, container images | Release binary from github.com/aquasecurity/trivy/releases (downloads its DB on first run) |
| Syft | SBOM | Release binary from github.com/anchore/syft/releases |

To use a binary that isn't on `PATH`, set `SF_SCANNER_BIN_<NAME>`, for example `SF_SCANNER_BIN_GITLEAKS=C:\tools\gitleaks.exe`.

## Continuous scanning

**Option A: GitHub webhook (real-time, needs a reachable server)**
1. Set `SF_GITHUB_WEBHOOK_SECRET` (and optionally `SF_GITHUB_TOKEN` with `repo:status` scope, so the gate result shows on the PR).
2. Register the GitHub repository in Commitly.
3. In GitHub, go to **Settings → Webhooks** and set:
   - Payload URL: `https://<host>/api/webhooks/github`
   - Content type: JSON
   - Secret: the same value as `SF_GITHUB_WEBHOOK_SECRET`
   - Events: Pushes and Pull requests

**Option B: GitHub Action (no server needed)**: copy [docs/github-action-example.yml](docs/github-action-example.yml). It scans the PR head against its base, fails only on *introduced* criticals, secrets or highs, writes a job summary and uploads SARIF. Commitly gates its own PRs this way ([.github/workflows/commitly-gate.yml](.github/workflows/commitly-gate.yml)).

**Option C: any CI or a local pre-push check:**
```bash
cd backend
python -m app.cli scan /path/to/repo --sarif out.sarif --markdown summary.md                    # release gate
python -m app.cli scan /path/to/pr-head --baseline /path/to/main --json result.json             # differential PR gate
```
Exit code 0 means pass, 1 means the gate failed, 2 means a scan error.

**Option D: before the commit even exists.** Run `python -m app.cli install-hook /path/to/your/repo` from `backend/`. Every `git commit` then scans only the staged content with Gitleaks and Semgrep. The commit is blocked on any secret or critical/high flaw. Secret values are never printed. An existing non-Commitly hook is never overwritten. To bypass once on purpose: `git commit --no-verify`.

**Scaling out:** set `SF_WORKER_MODE=external` on the API and start any number of workers (`cd backend && python -m app.worker --concurrency 2`), on the same machine or others sharing the database. Workers claim scans with one atomic update, never run two scans of the same repository at once, and relay progress events back to the live dashboard.

## Configuration

All settings are `SF_*` environment variables. See [backend/.env.example](backend/.env.example). `.env` is git-ignored.

| Variable | Default | Purpose |
|---|---|---|
| `SF_API_KEYS` | empty (local single-user) | `name:admin\|viewer:secret,...`. Enables authentication and roles |
| `SF_GITHUB_WEBHOOK_SECRET` | empty (webhook off) | HMAC secret for `/api/webhooks/github` |
| `SF_GITHUB_TOKEN` | empty | Optional. Posts `commitly/pr-gate` commit statuses and opens auto-fix pull requests |
| `SF_INCREMENTAL_PR_SCANS` | true | Scan only the files a PR changed |
| `SF_ALERT_WEBHOOK_URL` | empty | Optional. Slack incoming webhook or any https URL; alerts on verdict changes and failed PR gates |
| `SF_ALERT_WEBHOOK_SECRET` | empty | Optional. Signs each alert: `X-Commitly-Signature: sha256=<HMAC-SHA256 of the body>` |
| `SF_HISTORY_MAX_COMMITS` | 500 | How many recent commits the git-history secret check covers |
| `SF_LICENSE_LOOKUP` | false | Fill missing dependency licenses from the public PyPI / npm registries (sends package names and versions; off keeps scans offline) |
| `SF_PR_MAX_NEW_HIGH` | 0 | New high findings a PR may introduce |
| `SF_MAX_CONCURRENT_SCANS` | 1 | Worker pool size (4 measured as the best fit on a 4-core machine) |
| `SF_WORKER_MODE` | inprocess | `external`: the API only queues scans; run `python -m app.worker` processes to execute them |
| `SF_DATABASE_URL` | `sqlite:///./commitly.db` | `postgresql+psycopg://…` for PostgreSQL |
| `SF_SCAN_TIMEOUT_SECONDS` | 300 | Per-scanner timeout |
| `SF_MAX_UPLOAD_MB` / `SF_MAX_EXTRACTED_MB` | 50 / 300 | Upload and zip-bomb limits |
| `SF_ANTHROPIC_API_KEY` | empty | Optional Claude provider. Without it the rule-based analyst is used |
| `SF_ENABLED_SCANNERS` | all five | Comma-separated list |
| `SF_TRIVY_OFFLINE` | false | Use the cached Trivy DB only |

## Evidence

- **Tests:** 112 backend tests (pytest) and 15 frontend tests (vitest), plus lint, type check and production build. Scanner-dependent tests skip rather than fake results when a scanner is missing.
  ```bash
  cd backend && python -m pytest -q
  cd frontend && npm test && npm run lint && npx tsc --noEmit && npm run build
  ```
- **Benchmarks:** [benchmarks/RESULTS.md](benchmarks/RESULTS.md) covers detection on three repositories (including OWASP pygoat), scan time, incremental rescans, incremental PR scans, auto-fix effectiveness, remediation, parallel throughput, real-time latency and license coverage. Every number comes from a script in `benchmarks/`.

## What is real, what is not

| Status | Capability |
|---|---|
| **Implemented and tested** | Everything in the tables above except the items below. Verified on GitHub itself: the PR gate Action ([PR #1](https://github.com/jeevakumarr48/commitly/pull/1) fails on its new SQL injection) and the all-in-one Docker image (built and smoke-tested in CI: five scanners, sample scan, public-demo guard). This includes the live event stream (tested over real HTTP and in a browser), the webhook (signature, replay, push and PR flows), the differential PR gate, the CLI and SARIF, API-key roles, and parallel scans |
| **Implemented, not verified live** | Optional Claude provider (unit-tested with a mocked client; deliberately not run against the paid API, to keep the project zero-cost. The free rule-based analyst is the default); commit status posting and auto-fix pull requests on GitHub (tested with a stubbed GitHub API); the `docker compose` setup; `trivy image` container scans; PostgreSQL |
| **Not implemented** | Local LLM provider, SSO and multi-tenant teams, Alembic migrations, Redis event bus for multi-replica deployments |

## Layout
```
backend/app/
  api/            REST routers: repositories, scans, findings, supply chain, policies, audit, dashboard,
                  events (SSE), webhooks (GitHub), demo
  scanners/       adapter interface + Semgrep, Gitleaks, Trivy (fs + image), Checkov, Syft
  engine/         orchestrator, ingest (normalize, correlate, differential PR diff), risk, policy
  ai/             provider abstraction: rule_based (default), claude_provider (optional), validation
  integrations/   GitHub commit status
  events.py       thread-safe event bus         auth.py   API keys and roles
  cli.py          CI command line                sarif.py  SARIF 2.1.0 export
frontend/src/     Next.js app; lib/live.tsx is the real-time client
benchmarks/       reproducible measurement scripts + RESULTS.md
samples/          intentionally vulnerable demo app (fake credentials) + remediated variant
action.yml        reusable GitHub Action
docs/             ARCHITECTURE, SECURITY_PRIVACY, AI_DISCLOSURE, DEMO, CHECKLIST
```

## License and credits

Built on Semgrep CE, Gitleaks, Trivy, Checkov, Syft, FastAPI, SQLAlchemy, Next.js, Tailwind CSS, Recharts and Radix UI. Licenses are listed in [docs/OPEN_SOURCE.md](docs/OPEN_SOURCE.md). See [docs/AI_DISCLOSURE.md](docs/AI_DISCLOSURE.md) for how AI tools were used to build Commitly.
