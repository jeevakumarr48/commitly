# Commitly evaluation results

Measured on 2026-12-02. Every number below comes from a real run of the scripts in this folder. Nothing is estimated or invented. Each measurement is a single run unless a range is shown, so treat timings as indicative rather than statistically tested.

## Setup

| Item | Value |
|---|---|
| Machine | Linux x86-64 cloud container (not the presentation laptop) |
| Commitly | backend at the current commit, SQLite, scans run inline, fresh database per script |
| Scanners | Semgrep 1.187.0 with Commitly's offline rule pack, Checkov 3.4.11, Gitleaks, Trivy and Syft built from source (they report "dev" versions) |
| Trivy | vulnerability DB cached in advance, scans use `--skip-download` |
| AI provider | rule-based fallback only. No Claude API key was configured, so the Claude path was not measured |
| Repository context | every repo registered as internet-facing with high business criticality |

## Datasets

| Repository | Origin | Commit | Ground truth |
|---|---|---|---|
| vulnerable-shop | Commitly's own sample, 17 planted issues | in repo | yes, planted list in its README |
| Vulnerable-Flask-App | github.com/we45/Vulnerable-Flask-App, cloned by Commitly | b6a4f97 | no |
| pygoat (OWASP) | github.com/adeyosemanputra/pygoat, cloned by Commitly | 2aa4cc1 | no |

## Table 1. Findings per repository

| Repository | Raw results | Unique findings | Merged | Dependency | SAST | Secrets | IaC | SBOM components | Release decision | Security score |
|---|---|---|---|---|---|---|---|---|---|---|
| vulnerable-shop | 69 | 67 | 2 | 39 | 9 | 3 | 16 | 60 | BLOCKED | 8.5 |
| Vulnerable-Flask-App | 100 | 100 | 0 | 85 | 8 | 4 | 3 | 34 | BLOCKED | 5.8 |
| pygoat | 693 | 689 | 4 | 572 | 31 | 35 | 51 | 152 | BLOCKED | 1.1 |

In vulnerable-shop, both merges were cross-scanner: Gitleaks and Semgrep reported the same two secrets, and Commitly kept one finding listing both scanners. In pygoat, the 4 merges were repeats from a single scanner. No finding in the two public repos was reported by more than one scanner. So cross-scanner correlation worked where scanners overlapped, but the overlap was small in practice.

Figure: `figures/fig1_findings_by_category.png`

## Table 2. Detection of planted issues (vulnerable-shop)

| Planted issue | Detected by | Detected |
|---|---|---|
| SQL injection (f-string into execute) | Semgrep | yes |
| Command injection (shell=True) | Semgrep | yes |
| Insecure deserialization (pickle) | Semgrep | yes |
| Insecure deserialization (yaml.load) | Semgrep | yes |
| Weak hash (md5) | Semgrep | yes |
| Flask debug mode | Semgrep | yes |
| Stripe-style key literal | Gitleaks and Semgrep | yes |
| GitHub-token-style literal | Gitleaks and Semgrep | yes |
| Hard-coded password | Semgrep | yes |
| Old Python packages (flask, pyyaml, requests, jinja2) | Trivy | yes, all 4 |
| Old npm packages (lodash, minimist, express) | Trivy | yes, all 3 |
| eval in JavaScript | Semgrep | yes |
| innerHTML (XSS) | Semgrep | yes |
| child_process exec with interpolation | Semgrep | yes |
| Public S3 bucket | Checkov | yes |
| SSH open to 0.0.0.0/0 | Checkov | yes |
| Dockerfile: root user, no HEALTHCHECK | Checkov | yes, both |

Result: 17 of 17 planted issues detected (recall 1.0 on this sample). **Threat to validity:** the sample and the Semgrep rules were written for the same project, so this shows the pipeline works end to end. It is not an independent accuracy measure. The public repos have no labeled ground truth, so precision and recall were not computed for them.

## Table 3. Scan time

| Scenario | Wall time |
|---|---|
| vulnerable-shop, cold scan, first in process | 8.3 s |
| vulnerable-shop, cold scan, later in process | 5.1 s |
| vulnerable-shop, rescan of unchanged source (3 runs) | 0.035 to 0.089 s |
| vulnerable-shop, rescan after fixes | 4.9 s |
| Vulnerable-Flask-App, including GitHub clone | 9.9 s |
| pygoat, including GitHub clone | 10.6 s |

Unchanged rescans reuse the earlier results through a content hash, about 140 times faster than a cold scan (5.1 s against 0.037 s). Normalization, correlation and persistence took 18 to 36 ms per scan. Risk scoring plus the policy and release evaluation took 18 to 39 ms. Per-scanner times are in `figures/fig2_scanner_time.png`: Checkov and Semgrep dominate, and Gitleaks and Trivy stay under 0.3 s.

## Table 4. Remediation loop (vulnerable-shop)

| Metric | Before fixes | After fixes |
|---|---|---|
| Open findings | 67 | 32 |
| Critical / high / medium / low | 4 / 27 / 25 / 11 | 0 / 8 / 16 / 8 |
| Release decision | BLOCKED (4 criticals, 3 exposed secrets) | WARNINGS (8 high-risk findings need approval) |
| Readiness score | 0 | 53 |
| Security score | 8.5 | 24.3 |
| Auto-resolved on rescan | n/a | 51 |
| New on rescan | n/a | 16 |

The 16 new findings are real. The upgraded dependencies still carry newer CVEs, and the fix pass deliberately left the infrastructure files unchanged. Figure: `figures/fig3_before_after.png`

## Table 5. AI analysis and patches (rule-based fallback)

| Metric | Value |
|---|---|
| SAST findings analyzed | 9 |
| Analysis latency, median / max | 6.5 ms / 11.2 ms |
| Exact, applicable patches produced | 4 of 9 (yaml.load, innerHTML, Flask debug, md5) |
| Patches that applied cleanly | 4 of 4 |
| Python patches that passed a syntax check | 3 of 3 |
| Explanation only, no patch | 5 of 9 (SQL injection, command injection, pickle, eval, exec) |

The five findings without a patch need a design change, such as parameterized queries or removing eval, so the fallback explains the fix rather than inventing an unsafe diff. Rescanning to confirm a patch removes its finding is implemented but was skipped in these runs.

## Engineering issues found by the evaluation

1. **Slow scanner version check.** Without `--disable-version-check`, `semgrep --version` contacted the network and stalled for 30 s per scan, which made a cold scan take 37 s. After the fix (adding the flag and caching the probe), a cold scan takes 5 s.
2. **Crash on a repeated CVE.** pygoat reports one CVE against two packages in the same scan, and ingest failed with a unique-constraint error, so the whole scan was marked failed. Fixed, with a regression test that fails before the fix and passes after it.
3. **Race between parallel scans (Round 2).** With 4 workers, about 1 scan in 8 failed when two scans inserted the same CVE at once. Fixed with `INSERT … ON CONFLICT DO NOTHING`. After the fix, 32 of 32 scans across four repeated runs completed, and the 12-scan run below had 0 failures.

## Observations for the discussion section

- **Risk saturates when context is uniform.** With every repo marked internet-facing and high criticality, 46% (vulnerable-shop), 44% (Flask) and 32% (pygoat) of findings landed in the critical risk band. The ranking still orders findings, but the bands only separate well when repositories have different context.
- **Most volume comes from dependencies.** They make up 58%, 85% and 83% of findings. That supports giving supply-chain findings their own policy rules rather than treating every finding the same.
- **The offline rule pack is narrow.** Semgrep with Commitly's own rules found 8 SAST issues in Vulnerable-Flask-App. The comparison with the community `p/default` ruleset could not run because the Semgrep registry was not reachable from the test machine. Running it is listed as future work.

## Limitations

- Single runs, without repeated trials or variance.
- Three repositories, one of them self-made.
- No ground truth for the public repos.
- Timings come from a cloud container, not the laptop used for the demo.
- The Claude API path was not exercised.
- Trivy's DB download time is excluded.


# Round 2 additions (measured 2026-12-12)

The sample results above were re-run after the Round 2 changes and are unchanged: 69 raw results became 67 findings, 51 were auto-resolved after the fixes, and the release went from BLOCKED to WARNINGS.

## Table 6. Parallel scans (`run_scale.py`)

12 distinct copies of vulnerable-shop were queued at once, so the unchanged-source cache could not apply. Each run used a fresh process and database on a 4-core container. The API was probed every 0.2 s during the load.

| Workers | Total time | Throughput | Completed | API p50 | API p95 |
|---|---|---|---|---|---|
| 1 | 83.4 s | 8.6 scans/min | 12 / 12 | 11.9 ms | 27.8 ms |
| 2 | 47.8 s | 15.1 scans/min | 12 / 12 | 12.4 ms | 48.5 ms |
| 4 | 33.1 s | 21.7 scans/min | 12 / 12 | 22.1 ms | 52.7 ms |

Going from 1 to 4 workers gives 2.5× the throughput, and the dashboard API stays responsive under load. The scaling is sub-linear because Checkov and Semgrep are CPU-bound on 4 cores.

## Table 7. Real-time latency (`run_latency.py`)

| Metric | Run 1 | Run 2 |
|---|---|---|
| Events received for one scan | 13 | 13 |
| Publish → client receipt, median | 0.6 ms | 0.7 ms |
| Publish → client receipt, max | 1.3 ms | 1.5 ms |

The client and server were on the same machine, so this measures Commitly's own overhead, not network latency.

## Table 8. Differential pull-request gate

| Scenario | Introduced | Fixed | Gate | Exit code |
|---|---|---|---|---|
| Sample PR adds `payments.py` (SQL injection + fabricated token) over 67 existing findings | 2 (1 critical, 1 high secret) | 0 | FAIL | 1 |
| CLI: head = vulnerable sample, baseline = same code | 0 | 0 | PASS | 0 |
| CLI: head = fixed sample, baseline = vulnerable sample | 16 (upgraded packages carry newer CVEs) | 51 | FAIL (3 new high) | 1 |
| CLI: head = vulnerable sample, baseline = fixed sample | 51 | 16 | FAIL (4 critical, 3 secrets, 22 high) | 1 |

Existing debt never fails an unrelated PR (row 2). The gate still catches real regressions such as newly vulnerable package versions (row 3).

## Table 9. Incremental pull-request scans (`run_incremental.py`)

Each scenario was scanned twice in fresh processes, once with `SF_INCREMENTAL_PR_SCANS=false` (every scanner on the whole tree) and once with it on (Semgrep and Gitleaks on changed files only; Checkov only if IaC changed; Trivy and Syft only if a dependency manifest changed). Scanner time is the sum of scanner runtimes for the PR head.

| Scenario | Full scan | Incremental | Speed-up | Skipped | Introduced / fixed (both modes) | Same findings and gate |
|---|---|---|---|---|---|---|
| Sample: PR adds one insecure file | 6,238 ms | 2,130 ms | 2.9× | Trivy, Checkov, Syft | 1 / 0, FAIL | Yes |
| Sample: PR applies all fixes (many files) | 6,374 ms | 5,796 ms | 1.1× | none | 16 / 51, FAIL | Yes |
| pygoat (OWASP): PR adds one insecure file | 9,338 ms | 1,894 ms | 4.9× | Trivy, Checkov, Syft | 1 / 0, FAIL | Yes |

The introduced findings were compared item by item (rule, file, line) and were identical in every scenario. A PR that touches many files and the dependency manifests gets almost no speed-up, as expected. "Fixed" is only counted for findings the incremental scan could have re-observed, so skipping a scanner never makes a finding look fixed.

## Table 10. One-click auto-fix (`run_autofix.py`)

Each project was scanned, the auto-fix change set was built, and the change set was then verified by a real differential rescan (the same PR gate a user sees).

| Project | Open findings | Changes (dependency / code) | Files | Findings targeted | Verified fixed | Verified introduced | Gate | Build time |
|---|---|---|---|---|---|---|---|---|
| vulnerable-shop (sample) | 67 | 11 (7 / 4) | 4 | 31 | 21 | 0 | PASS | 107 ms |
| pygoat (OWASP) | 689 | 102 (76 / 26) | 44 | 598 | 597 | 0 | PASS | 362 ms |

- On the sample, the 10 targeted findings that the rescan did not clear are exactly the npm advisories whose fix needs `npm install` to regenerate `package-lock.json`; auto-fix says so on each of those items.
- **An engineering issue the benchmark found.** The first version upgraded each package to the lowest version that fixed its known advisories. On pygoat that rescan introduced 22 findings (for example Django 5.2.17 and cryptography 48.0.1 have newer advisories of their own), the same effect as Table 8 row 3. Auto-fix now re-checks every bumped Python manifest against Trivy's local database and moves forward until the target is clean (up to 3 rounds). After the change: 0 introduced and the gate passes.
- Secrets and design-level issues (SQL injection, transitive dependencies) are never edited. They are listed as "needs a human" with the reason: 19 items on the sample, 40 on pygoat.

## Table 11. External worker processes (`run_workers.py`)

12 distinct copies of the sample were queued through a real API server running in `SF_WORKER_MODE=external`. K separate `python -m app.worker` processes (concurrency 1 each) drained the database queue. A live SSE client counted `scan.finished` events relayed from the workers. Each K used a fresh database, on a 4-core machine.

| Worker processes | Total | Scans/min | Completed | Live completion events | API p50 / p95 |
|---|---|---|---|---|---|
| 1 | 60.4 s | 11.9 | 12 / 12 | 12 / 12 | 15.9 / 33.1 ms |
| 2 | 33.9 s | 21.2 | 12 / 12 | 12 / 12 | 15.6 / 27.2 ms |
| 4 | 25.6 s | 28.1 | 12 / 12 | 12 / 12 | 31.9 / 75.7 ms |

Throughput rose 2.4× from 1 to 4 processes, with no failures and no lost live events. It is higher than the in-process pool in Table 6 (21.7 scans/min with 4 threads), because each worker has its own interpreter. With 4 scanners competing for 4 cores, API latency rises but stays under 80 ms at p95.

## Table 12. Reachability, OWASP mapping and pre-commit (`run_insights.py`)

| Measure | vulnerable-shop (sample) | pygoat (OWASP) |
|---|---|---|
| Open dependency findings | 39 | 572 |
| Imported by first-party code / direct but not imported / not determined | 6 / 21 / 12 | 273 / 299 / 0 |
| Dependency findings in the critical/high risk bands: before → after reachability | 18 → 14 | 203 → 151 |
| OWASP categories failing (open critical/high) | A03 A04 A05 A06 A07 A08 | A01 A02 A03 A04 A06 A07 A08 |
| Categories clear | 2 of 10 | 1 of 10 |
| Findings mapped by CWE / by type / unmapped | 32 / 35 / 0 | 259 / 430 / 0 |
| CWE Top 25 weaknesses present | 9 | 20 |
| Pre-commit hook: whole project staged as one commit | 9 files, 1.6 s, blocked (9 issues) | 462 files, 2.6 s, blocked (42 issues) |

- **Reachability changes priority; it never hides anything.** On pygoat, 52 dependency findings left the critical/high bands, because the vulnerable package is a direct dependency that no first-party file imports.
- **Its main limit.** A package loaded only by a framework is labeled "not imported" even though it runs. For example, Jinja2 is used by Flask without being imported. The label says so.
- **Pre-commit sees only the index.** The hook scans the index (what will be committed), so its time grows with the size of the change, not the repository.

## Table 13. License compliance (`run_licenses.py`)

| Measure | vulnerable-shop (sample) | sample + 2 risky packages | pygoat (OWASP) |
|---|---|---|---|
| Packages in the dependency inventory | 57 | 59 | 119 |
| License evidence, offline (scanner metadata only) | 53 (93.0%) | 55 (93.2%) | 0 (0%) |
| License evidence with registry lookup | 57 (100%) | 59 (100%) | 119 (100%) |
| Registry lookup time, cold cache | 0.09 s (4 packages) | cached | 2.45 s (119 packages) |
| Packages needing attention | 0 | 2: ag-grid-enterprise ("Commercial", proprietary), ckeditor5 (GPL-2.0-or-later) | 1: certifi (MPL-2.0, weak copyleft, low) |
| License effect on the release | none | Blocked by "network-copyleft and non-open licenses"; GPL needs approval | none (weak copyleft is informational) |

- **Why the lookup matters.** Trivy reads licenses from npm lockfiles but not from `requirements.txt`, so Python projects start with almost no license evidence. Unknown is never treated as permissive: it is shown as a coverage gap.
- **The risky packages are real.** The third column adds two published npm packages with the licenses their registry pages declare; nothing is made up.
- **PR gate.** `tests/test_licenses.py` scans a base branch with a GPL package, then a PR that adds an AGPL package. The gate fails on the AGPL package only; the existing GPL package is not "new".

## Test suite
- **Backend:** 112 tests (pytest). The tests cover:
  - webhook signature and replay;
  - push and PR flows, and the read-only guarantee for PR scans;
  - incremental plans;
  - auto-fix, including a stubbed GitHub API that proves a PR is opened and nothing is merged or pushed to the default branch;
  - trends, external workers (atomic claims, cross-process events), reachability, OWASP mapping and the pre-commit hook;
  - license compliance: 23 SPDX normalization cases, registry lookup (input validation, caching), policies and the PR gate;
  - the CLI, SARIF, API-key roles and the event bus.
- **Frontend:** 15 tests (vitest), plus lint, type check and production build.
