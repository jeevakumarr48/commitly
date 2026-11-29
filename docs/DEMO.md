# Five-minute demo

**Setup (before the demo):** backend and frontend running, Semgrep, Gitleaks, Trivy, Checkov and Syft on `PATH`, and an empty database (delete `backend/sentinelforge.db`).
Run Trivy once beforehand so its vulnerability DB is cached.

| Time | Do | Say |
|---|---|---|
| 0:00 | Open **Overview** (empty) | "SentinelForge sits on top of the scanners teams already use and decides what matters." |
| 0:20 | Click **Load sample repository (demo data)** | "This is an intentionally vulnerable shop app, labeled as a sample. The scan is real." |
| 0:40 | Repository page: watch scanner rows finish | "Five scanners ran one after another, each isolated with a timeout. 69 raw results became 67 findings: Gitleaks and Semgrep both caught the same secrets, so we merged them." |
| 1:30 | **Release readiness** card: **BLOCKED** | "Deterministic policies, not AI, block this release: 4 criticals and 3 exposed secrets. Each decision links to its evidence." |
| 2:00 | **View findings**, sorted by risk | "Risk is explainable: the SQL injection is high from the scanner, plus internet-facing and business-critical context." |
| 2:30 | Open the `yaml.load` finding, click **Analyze** | "The analyst explains it with this file and line, and states its limits: data flow wasn't traced." |
| 3:00 | Click **Suggest fix** | "An exact one-line patch, statically checked: it applies cleanly and the file still parses. Nothing is auto-merged." |
| 3:30 | **Supply Chain** | "Dependency inventory, vulnerable packages, licenses, and a CycloneDX/SPDX export." |
| 3:50 | Back on the repository, click **Apply sample fixes** | "The team fixed injections, rotated secrets and upgraded dependencies. Rescan." |
| 4:20 | Release goes **BLOCKED → WARNINGS**, score rises, 51 findings auto-resolved | "Remaining high-risk items now need an approval instead of blocking." |
| 4:45 | **Audit & Reports** → Export CSV | "Every scan, analysis, patch and decision is in the audit trail." |

Numbers above come from a test run on 2026-11-29. They change as scanner databases update.
Manual alternative to the buttons: `python samples/build_demo_zips.py` writes both ZIPs to `samples/dist/`.
