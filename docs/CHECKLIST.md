# Definition of done (Round 2)

Verified on 2026-12-12 in a Linux environment with all five scanners installed, using a real browser (Chrome headless) against production builds. Not yet run on Windows by us.

**Platform**
- [x] Backend, frontend and database start cleanly (uvicorn, `next build` + `next start`, SQLite)
- [x] Secure ZIP upload (traversal, absolute path, symlink, zip-bomb and non-zip cases tested)
- [x] GitHub clone path (benchmarked on Vulnerable-Flask-App and OWASP pygoat)
- [x] Five scanners run; failures, timeouts and missing scanners are isolated and labeled
- [x] Normalization, cross-scanner correlation, explainable risk, auto-resolve on rescan

**Real-time and lifecycle**
- [x] Live event stream (SSE) with replay on reconnect; live activity feed and notifications; pages refresh themselves
- [x] GitHub webhook: HMAC signature, replay protection, push → scan, PR → differential gate (tested end to end with a local clone stand-in)
- [x] Differential PR gate never modifies main-line findings or release decisions (tested)
- [x] CI command: release gate, PR gate, SARIF, JSON and Markdown outputs, exit codes (tested)
- [x] Reusable GitHub Action and a self-gating workflow (verified on GitHub: PR #1 fails on its new SQL injection)
- [x] Commit status reporting (tested with a stubbed HTTP call; not yet against GitHub)

**Efficiency**
- [x] Incremental PR scans: identical introduced findings and gate in 3 of 3 scenarios, up to 4.9× faster (tested and benchmarked)
- [x] One-click auto-fix: preview, patch download, verify by rescan (0 introduced on the sample and on pygoat), GitHub PR (tested with a stubbed GitHub API; not yet run against GitHub)
- [x] Security trends: score over time, introduced vs fixed, mean time to fix (tested; checked in the browser)

**Visibility features**
- [x] External worker processes with an atomic database queue and cross-process live events (tested; benchmarked with 1, 2 and 4 workers)
- [x] Import-level reachability for dependency findings (tested; benchmarked on the sample and pygoat)
- [x] OWASP Top 10 and CWE Top 25 mapping, with a compliance page and an HTML report (tested; checked in the browser)
- [x] Pre-commit hook on staged content (tested; run against a real git repository)
- [x] MIT license, README badges, screenshots and demo GIF

**Deployment**
- [x] All-in-one Docker image built and smoke-tested in CI (five scanners available, sample scan completes and is blocked, public-demo guard refuses deletes)
- [ ] Public demo on a Hugging Face Space (workflow ready; needs the owner's HF token)
- Claude provider against the live API: intentionally not run, to keep the project at zero cost. The free rule-based analyst is the default and is what every benchmark measures. `benchmarks/run_ai_live.py` is there for anyone who wants to test the optional Claude path with their own key.

**Security, performance, scale**
- [x] API keys with admin and viewer roles across REST, downloads and the live stream (tested, and checked in the browser)
- [x] Parallel scans: 12 scans with 1, 2 and 4 workers, 0 failures after fixing a CVE-insert race
- [x] Benchmarks reproducible from `benchmarks/`

**Quality**
- [x] Backend 71/71, frontend 12/12, lint, type check, production build
- [x] README with installation, architecture, security and privacy, AI disclosure, demo script

## Not done / not verified
- Claude provider against the live API (no key available; mocked tests only)
- `docker compose` setup run; PostgreSQL run; `trivy image` against a real image
- SSO and multi-tenant teams, local LLM provider, Redis event bus for multiple API replicas
