# Architecture

```
                 GitHub ──webhook (HMAC)──┐        GitHub Actions ──▶ app.cli (in-process, SARIF out)
                                          ▼
Browser (Next.js) ──REST/JSON──▶ FastAPI ─┬─▶ SQLAlchemy ──▶ SQLite (Postgres optional)
        ▲                          │      └─ AuthMiddleware (API keys: admin / viewer)
        └──── SSE /api/events ◀────┤  event bus (thread-safe, replay by Last-Event-ID)
                                   │
                                   ├─ ThreadPool (size SF_MAX_CONCURRENT_SCANS)
                                   │    └─ Orchestrator ─▶ adapters ─▶ subprocess (argv list, no shell, timeout, minimal env)
                                   │                         Semgrep · Gitleaks · Trivy · Checkov · Syft
                                   │       └─ ingest: normalize ▶ fingerprint ▶ correlate ▶ persist ▶ auto-resolve
                                   │       └─ post_scan: risk.rescore ▶ policy.evaluate_release
                                   ├─ auto-fix: deterministic change set ▶ patch │ verify (PR gate) │ GitHub PR (never merged)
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

## Real-time layer
* `app/events.py` is an in-process publish/subscribe bus. Scan workers (threads) publish `scan.queued`, `scan.started`, `scanner.started`, `scanner.finished` (count, severity breakdown, top 5 preview, duration) and `scan.finished` (release status or PR gate, new / fixed / auto-resolved counts).
* `GET /api/events` streams them as Server-Sent Events, optionally filtered by repository. Heartbeats run every 15 s. Reconnecting clients send `Last-Event-ID` and the last 200 events are replayed, so short network drops lose nothing. A slow client drops its oldest events instead of slowing a scan.
* The browser keeps one stream per tab (`frontend/src/lib/live.tsx`). It uses a fetch-based reader so the API key header can be sent, and it reconnects with exponential backoff. On each event it revalidates the cached API data (debounced 250 ms), so every open page updates without polling, and the decision appears as a notification.
* Measured: 0.7 ms median from publish to receipt on localhost (`benchmarks/run_latency.py`).
* Scaling beyond one API process: swap the bus for Redis pub/sub behind the same `publish()` / `subscribe()` interface. That is not implemented.

## Pull requests (differential gate)
1. GitHub sends `pull_request` (opened, synchronize, reopened, ready_for_review). The receiver checks the HMAC signature in constant time, rejects replays by delivery id, caps the body at 2 MB, and accepts only `https://github.com/` heads with safe branch names for repositories already registered.
2. The PR head is shallow-cloned into its own workspace (`<repo>pr`), so the default-branch copy is never touched.
3. **Incremental plan** (`engine/incremental.py`, on by default). Per-file SHA-256 hashes of the default-branch workspace and the PR head give the changed and deleted files. Changed files are copied to a delta workspace. Semgrep and Gitleaks scan only the delta; Checkov runs only if an IaC file changed; Trivy and Syft run on the full head only if a dependency manifest changed. Skipped scanners are recorded as `skipped` with the reason. A finding counts as *fixed* only if the plan could have re-observed it (its file was touched or deleted, or Trivy ran), so skipping never inflates the fixed count. Falls back to a full scan when there is no baseline or the scan is forced.
4. The planned scanners run. `ingest.diff_against_baseline` fingerprints the results and compares them with the repository's tracked findings **without writing anything**:
   * *introduced* means present in the PR but not already open or accepted on the default branch;
   * *fixed* means open on the default branch and absent in the PR, counted only when every scanner that reported it succeeded.
5. `ingest.pr_gate` fails on any new critical, any new secret, or more than `SF_PR_MAX_NEW_HIGH` new highs. Pre-existing debt never blocks an unrelated PR.
6. The result is stored on the scan, streamed live, shown on **Pull Request Security**, and, with `SF_GITHUB_TOKEN`, posted as the `commitly/pr-gate` commit status.
7. PR scans use `trigger="pull_request"` and are excluded from release evaluation, so they can never change the main line's release decision.

Pushes to the default branch run a normal scan, which updates findings, auto-resolves fixed ones and re-evaluates the release.

`app.cli` runs the same pipeline in-process with a throwaway database (`--baseline` switches to the differential gate). It writes SARIF 2.1.0, JSON and a Markdown job summary, and exits 0, 1 or 2. `action.yml` wraps it as a reusable GitHub Action.

## Auto-fix
`engine/autofix.py` turns open findings into a reviewable change set. It never guesses:
* **Dependencies.** Pinned Python requirements (`pkg==x`) and direct npm `package.json` entries move to the lowest version that fixes every open advisory for that package, preferring the same major line. Bumped Python manifests are then re-scanned with Trivy's local database. If the target has advisories of its own, the target moves forward, up to 3 rounds. Transitive and unpinned packages are listed for a human.
* **Code.** Only rules with an exact mechanical rewrite (for example `yaml.load` → `yaml.safe_load`, `innerHTML` → `textContent`, `debug=True` → `debug=False`). The line must still match what was scanned, or the fix is refused. Secrets are never edited; they are listed for rotation.
* **Outputs.**
  * `GET /api/repositories/{id}/autofix` returns a preview and a unified diff.
  * `…/autofix.patch` downloads the patch.
  * `POST …/autofix/verify` applies the fixes to a private copy and runs it through the incremental PR gate, so the user sees what clears and confirms nothing new is introduced.
  * `POST …/autofix/pull-request` (GitHub repositories with `SF_GITHUB_TOKEN` only) creates the branch `commitly/autofix-<time>` from the default branch and commits each file only if GitHub's copy still equals the scanned copy, so newer work is never overwritten. It then opens a PR. It never merges and never writes to the default branch. Every action is audited.

## Trends
Each completed non-PR scan stores a posture snapshot (score, release status, open counts) in its summary. `GET /api/dashboard/trends` builds three things from these snapshots and from finding timestamps (`first_seen_at`, `resolved_at`):
* the score series (the average of each repository's latest score after every scan);
* introduced vs fixed findings per day or week (automatic bucket size);
* mean time to fix, overall and per severity.

PR scans never move the trend.

## Reachability (import level)
`engine/reachability.py` indexes the repository's own Python and JavaScript/TypeScript import statements by parsing text, never executing anything. It skips `node_modules`, virtualenvs and build output. Each dependency finding then gets one of three labels:
* **imported**: first-party code imports the package. This is evidence; +0.5 risk, with the importing files listed.
* **not imported**: a *direct* dependency that nothing imports. It may be unused, or loaded indirectly by a framework or CLI tool; −1.5 risk. It is still listed.
* **not determined**: transitive packages and unsupported ecosystems. No claim is made.

Distribution names are mapped to import names where they differ (`pyyaml` → `yaml`, `pillow` → `PIL`, …). This is not call-graph analysis, and every factor says so.

## License compliance
`engine/licenses.py` turns each dependency's license into SPDX ids and one category: permissive, public domain, weak copyleft (LGPL, MPL, EPL), strong copyleft (GPL, EUPL), network copyleft (AGPL, SSPL), source-available (BUSL, Elastic, Commons Clause, non-commercial), proprietary ("UNLICENSED", "Commercial") or unknown.
* **Evidence:** the license Trivy or Syft read from package metadata. With `SF_LICENSE_LOOKUP=true`, packages without one are looked up on the PyPI JSON API or the npm registry for that exact name and version (validated names, 6 s timeout, 8 parallel requests, cached on disk). Unknown is never assumed permissive.
* **Expressions:** `A OR B` takes the least restrictive option; `A AND B`, `WITH` exceptions and scanner lists take the most restrictive.
* **Findings:** risky categories become `license` findings (proprietary, source-available and network copyleft are high; strong copyleft medium; weak copyleft low), fingerprinted by package and manifest so a version bump keeps the same finding. They flow through auto-resolve, risk scoring, the dashboard and the differential PR gate, which names a newly added high-risk license in its reasons.
* **Policies:** `license_categories` rules. Defaults: block network copyleft, source-available and proprietary; require approval for strong copyleft. `prohibited_licenses` now compares exact SPDX ids, so banning `GPL-3.0` no longer matches `LGPL-3.0`.
* **Not legal advice:** obligations depend on how the software is distributed, and every view says so. License findings are left out of the OWASP report.

## Secrets in git history
`engine/history.py`, `POST /api/repositories/{id}/history-secrets` (runs in the background; the card polls). A deeper clone
(`--depth SF_HISTORY_MAX_COMMITS`, hooks disabled) goes to a temporary folder and `gitleaks git --redact` checks it. Each hit is
compared with the open Gitleaks findings of today's code by (file, rule): a match is *still in the code*, otherwise *deleted, still
in history*. Results live in `history_audits`, apart from findings, because a deleted key no longer changes the code's verdict
but still has to be rotated. The bundled samples get a three-commit history built by Commitly itself (import, add a deploy file
with a fabricated token, delete it); an uploaded `.git` is never used.

## Release report and alerts
`GET /api/repositories/{id}/release-report.md` assembles the latest non-simulated evaluation, its policy decisions with versions,
the scan and scanner versions it came from, the top ten open issues by risk, license findings and the latest history check, then
appends a SHA-256 of the body. `integrations/alerts.py` posts on a verdict change (not on every scan, and not for a clean first
scan) and on a failed PR gate, from a daemon thread with a 10 s timeout so a slow receiver never delays a scan.

## Compliance mapping
`engine/compliance.py` maps each open finding to an OWASP Top 10 (2021) category:
* first by its CWE ids, using OWASP's published CWE lists;
* otherwise by finding type: dependency/container → A06, IaC → A05, secret → A07.

Findings that fit neither are reported as unmapped, never forced into a category. It also counts CWE Top 25 (2024) occurrences. `GET /api/compliance/owasp` returns the data, and `/owasp/report.html` an escaped, printable report. A category is FAIL with open critical/high findings, WARN with only lower ones, PASS with none.

## Pre-commit hook
`app/precommit.py` reads the **index** version of each staged file (`git show :path`), so it checks exactly what will be committed. It runs Gitleaks and Semgrep on a temporary copy of those files and blocks on secrets or critical/high SAST. Secret values are never printed. Commitly writes the hook only if no other hook is already there.

## Concurrency and scale
* Scans run in a bounded `ThreadPoolExecutor`. Scanners are separate processes, so parallel scans use multiple cores. Only one scan per repository runs at a time (HTTP 409 otherwise; webhooks answer `busy`).
* SQLite runs in WAL mode with `busy_timeout`. Shared rows such as the global CVE table are written with `INSERT … ON CONFLICT DO NOTHING`, which is safe under parallel scans on SQLite and PostgreSQL. A race found by the scale test was fixed this way.
* Measured with 12 queued scans on 4 cores: 8.6 scans/min with 1 worker, 15.1 with 2, 21.7 with 4, and 0 failures (`benchmarks/run_scale.py`).
* **External workers** (`SF_WORKER_MODE=external`, `python -m app.worker`). The API only inserts `queued` scans. Each worker claims the oldest queued scan whose repository is idle with one atomic `UPDATE … WHERE status='queued' … RETURNING id`, so two workers can never take the same scan and a repository never runs two scans at once. Workers write their progress events to an `event_log` table. The API tails it every 200 ms into the in-memory bus, so live dashboards work unchanged. Rows older than an hour are pruned. A worker that dies leaves its scan `running`; the next worker to start marks scans running far beyond the timeout as failed. Measured with 12 scans: 11.9 scans/min with 1 worker process, 21.2 with 2, 28.1 with 4, with 0 failures and all 12 completion events delivered live (`benchmarks/run_workers.py`).
* Next steps for larger fleets: PostgreSQL (the claim query is standard SQL), and Redis pub/sub in place of the event table.

## Access control
`SF_API_KEYS="name:admin:secret,name:viewer:secret"` enables bearer-token authentication on every `/api/*` route except `/api/health` and the webhook, which uses HMAC instead.
* Keys are compared as SHA-256 digests in constant time.
* Viewer keys are read-only (GET), and the key name becomes the actor in the audit log.
* The browser keeps the key in session storage for the tab only.
* Downloads and the live stream use the same header, so no token ever appears in a URL.
* Without keys, Commitly runs in local single-user mode.

## AI safety design
* Analysis runs only when a user asks, and is cached by a hash of provider + model + context.
* Context is minimal: finding fields, a redacted snippet of up to 15 lines, manifest names and repo flags. No whole files or repositories.
* Repository-derived text is sent inside `<untrusted_repository_evidence>`; the system prompt says to treat it as data only.
* Output must match a JSON schema (structured outputs) and is validated again with Pydantic. Refusals, truncation and malformed output fall back to the rule-based engine.
* AI never changes finding status, policies or release decisions. Patches are never applied; model-generated patches are capped at 70% confidence.

## Database
Tables: users, teams, repositories, scan_jobs, scanner_executions, scanner_results, vulnerabilities, findings, dependencies,
sbom_components, policies, release_evaluations, policy_decisions, ai_analyses, suggested_patches, patch_validations, audit_logs, notifications.
Users, teams and notifications exist in the schema but have no UI yet. Access is controlled by API keys (see above).
Scan triggers: `manual`, `webhook` (push), `pull_request` (differential, read-only), `ci`, `container`.
