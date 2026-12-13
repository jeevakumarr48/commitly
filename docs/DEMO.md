# Five-minute demo video script

**Before recording:**
- Start the backend with `SF_MAX_CONCURRENT_SCANS=2` and the frontend (README Quick start). All five scanners should be on `PATH`, and the database empty (delete `backend/commitly.db`).
- Run Trivy once beforehand so its vulnerability DB is cached.
- Use a 1440×900 browser window.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Overview (empty), the green **Live** dot | "Commitly is a real-time Secure SDLC platform. It runs the open-source scanners teams already trust and turns their output into one clear ship or don't-ship decision for every commit, pull request and release." |
| 0:20 | Click **Load sample repository (demo data)** | "This is an intentionally vulnerable shop app with fake credentials, labeled as a sample. The scan is real." |
| 0:30 | Repository page: watch **Live activity** fill as each scanner finishes | "Results stream in live over Server-Sent Events: Semgrep for code, Gitleaks for secrets, Trivy for dependencies, Checkov for infrastructure, Syft for the SBOM. Each runs isolated, with a timeout, and never executes the code." |
| 1:00 | Notification **release BLOCKED**; Release readiness card | "Deterministic policies, not AI, block this release: 4 criticals and 3 exposed secrets. Every decision links to its evidence. 69 raw results became 67 findings, because Gitleaks and Semgrep found the same secrets and we merged them." |
| 1:30 | **View findings**, sorted by risk; open the SQL injection | "Risk is explainable: scanner severity plus context such as internet-facing and business-critical. Nothing is claimed that wasn't observed." |
| 1:55 | Open the `yaml.load` finding: **Analyze**, then **Suggest fix** | "The analyst explains the issue and suggests an exact one-line patch. The patch is checked to apply cleanly and parse. It's never auto-merged, and a human approves it. AI is optional; this is the offline rule engine." |
| 2:30 | Back on the repository: **Open sample PR** | "Now continuous security. A developer opens a pull request that adds a payment webhook." |
| 2:40 | Notification **PR #42 gate FAIL**; open **Pull Request Security** | "The pull request was scanned differentially. Out of 67 existing issues, only the two this PR introduces count: a new SQL injection and a leaked token. Old debt never blocks an unrelated PR, and the main branch is untouched. With GitHub connected, this arrives through a signed webhook and is posted back as a commit status, or runs as our GitHub Action with SARIF." |
| 3:20 | Repository: **Auto-fix** → **Verify by rescan** | "Commitly can also fix things itself. It upgrades each vulnerable package to a version that is actually clean, re-checked against the vulnerability database, and applies exact safe rewrites. Verify reruns the PR gate on the patched copy: 21 findings fixed, nothing new. With GitHub connected, one click opens a pull request. It's never merged for you." |
| 3:40 | Repository: **Apply sample fixes** and watch it live | "Now the team ships the full fix. Rescan." |
| 3:50 | Release goes **BLOCKED → WARNINGS**; score 8.5 → 24.3; **Security trends** card | "Fixed issues close automatically, and the trend shows the score climbing, introduced versus fixed, and mean time to fix. Pull requests scan only changed files: almost five times faster on a real project, with the same verdict." |
| 4:05 | **Compliance (OWASP)** → **Export report**; a finding marked *imported* | "Every finding maps to the OWASP Top 10 and the CWE Top 25, exportable for an auditor. Vulnerable packages your code actually imports rank higher; unused ones rank lower but stay visible. On **Supply Chain**, every dependency license is classified: AGPL or proprietary packages block the release, and a PR that adds one fails the gate." |
| 4:15 | Terminal: `git commit` blocked by the pre-commit hook | "And the earliest gate of all: the pre-commit hook stops a secret before it ever enters git history, in about two seconds." |
| 4:25 | **Settings → Access** (viewer vs admin) | "Security of the platform itself: API keys with admin and read-only roles, HMAC-verified webhooks, hardened uploads, and secrets redacted before storage." |
| 4:35 | `benchmarks/RESULTS.md` | "Everything is measured: 101 backend and 12 frontend tests. Scans take about 5 seconds, and separate worker processes scale to 28 scans a minute with zero failures. Live events arrive in under 2 milliseconds. Tested on OWASP pygoat too." |
| 4:50 | **Audit & Reports** → Export CSV | "Every scan, decision and approval is in the audit trail. Commitly: security at the speed of every commit." |

Numbers above come from test runs on 2026-12-12. They change as scanner databases update.

**Tip:** record in one take with the database freshly emptied, so the live stream shows every step.

**Optional CI segment (30 s):**
```
python ../samples/build_demo_zips.py          # writes samples/dist/vulnerable/vulnerable-shop
python -m app.cli scan ../samples/dist/vulnerable/vulnerable-shop --sarif out.sarif
```
It prints the BLOCKED verdict with reasons and exits with code 1.
