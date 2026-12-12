# How Commitly works, end to end

Commitly checks your code for security problems at every stage, from the first commit to the release, and tells you clearly whether it is safe to ship.

## 1. Connect a project
You add a repository in one of three ways:
- a GitHub link;
- a ZIP upload;
- the built-in sample app (labeled "sample").

Commitly copies the code into a private workspace and never runs it. Uploads are checked for tricks such as path traversal and zip bombs.

## 2. Scan
Five free, open-source scanners run side by side, each with a time limit:

| Scanner | What it checks |
|---|---|
| Semgrep | Code flaws such as SQL injection or unsafe YAML loading |
| Gitleaks | Leaked passwords and keys |
| Trivy | Vulnerable libraries (known CVEs) |
| Checkov | Cloud and infrastructure misconfigurations |
| Syft | The parts list (SBOM) of everything the app uses |

If one scanner fails, the others still finish, and the failure is shown.

## 3. Watch it live
Every step streams to the dashboard as it happens: scanner started, scanner finished with its counts, then the final verdict as a pop-up notification. Live updates arrive in under 2 ms on the same machine.

## 4. Make sense of the results
- **Merge duplicates.** Commitly merges duplicates: the sample's 69 raw results become 67 real issues.
- **Track issues across edits.** Each issue gets a stable fingerprint, so it is recognized after edits.
- **Close fixed issues.** Issues close automatically once they are fixed.
- **Score risk.** Each issue gets a risk score, and the reasons are shown. For example: critical severity, plus internet-facing, plus business-critical.

## 5. Decide: can we release?
Fixed rules (policies), not AI, give the verdict: **Ready**, **Warnings** or **Blocked**. Every decision links to the exact issues behind it. For example, the sample is blocked by its critical vulnerabilities and exposed secrets.

## 6. Get help fixing
- **Explain and suggest.** The built-in analyst explains each issue and suggests a fix. It works offline; Claude is optional.
- **One-click auto-fix.**
  - It upgrades vulnerable libraries to a version that is actually clean, double-checked against the vulnerability database.
  - It applies exact, safe code rewrites, for example `yaml.load` becomes `yaml.safe_load`.
  - You choose what happens next: download the patch, **verify it by rescanning**, or open a GitHub pull request.
  - Nothing is ever merged for you.
  - Secrets and design-level problems are never edited; they are listed for a person.

## 7. Guard every pull request
When a developer opens a pull request, GitHub notifies Commitly through a signed webhook. Commitly then:
- scans only the files that changed, which is up to 4.9× faster on a real project with the same verdict;
- compares the result with the main branch;
- judges only what the pull request *adds*, so old issues never block unrelated work;
- fails the check on a new critical issue, a new secret, or new high-severity issues beyond the allowed limit;
- posts the result back to GitHub.

The same check also runs inside GitHub Actions with no server, and outputs SARIF for GitHub code scanning.

## 8. Track progress over time
The trends view shows:
- the security score after every scan;
- issues introduced vs fixed per day or week;
- the average time to fix, overall and by severity.

## 9. Prove it
- **Audit trail.** Every scan, decision, approval, auto-fix and pull request is recorded and can be exported as CSV.
- **Software parts list.** The SBOM exports as CycloneDX or SPDX.
- **Access keys.** Admin keys can change things; viewer keys are read-only.

## The whole loop on the sample app
1. Load the sample: 67 issues, release **Blocked**, score 8.5.
2. A pull request adds an insecure payment file. The PR gate catches the two new problems and fails.
3. Auto-fix proposes 11 changes. Verifying them by rescan shows 21 issues fixed and nothing new.
4. The team applies the full fix: 51 issues close automatically, the release moves to **Warnings**, and the score rises to 24.3.
5. The trends card shows the improvement.
