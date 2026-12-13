# AI and open-source usage disclosure

The Round 2 rules allow AI tools and open-source technology when their use is disclosed. This page is that disclosure.

## AI used to build Commitly
- **Claude Code (Anthropic), running the Claude Opus 5.5 model**, was used as a pair-programmer. It wrote most of the code, the tests, the benchmark scripts and the documentation, working phase by phase under the team's direction.
- The team defined the product scope, requirements, priorities and naming, reviewed the results, and made the product decisions. Examples:
  - deterministic policies (not AI) decide releases;
  - the AI provider is optional, with a rule-based fallback;
  - pull requests are gated differentially.
- Every claim in the documentation is backed by a test or a benchmark script in this repository. Where something was not verified, the README says so.

## AI inside the product (runtime)
| Component | AI? | Notes |
|---|---|---|
| Scanning, correlation, risk scoring, policy and release decisions, PR gate | **No** | Deterministic and explainable by design |
| Finding explanation and fix suggestion | Optional | Default: the local rule-based engine (`backend/app/ai/rule_based.py`). Optional: the Claude API (`claude_provider.py`) when `SF_ANTHROPIC_API_KEY` is set |
| Guardrails | n/a | Minimal redacted context; untrusted-input framing; JSON-schema output validated with Pydantic; fallback to rule-based on refusal, truncation or invalid output; model-generated patches capped at 70% confidence and never auto-applied |

The Claude path is an optional extra. It is unit-tested with a mocked client, and was deliberately not run against the paid API, to keep the project zero-cost. Anyone with a key can measure it with `benchmarks/run_ai_live.py`. The rule-based path is what every benchmark measured.

## Open-source components
| Component | Use | License |
|---|---|---|
| Semgrep CE | SAST engine (Commitly ships its own offline rules) | LGPL-2.1 |
| Gitleaks | Secret detection | MIT |
| Trivy | Dependency and image vulnerabilities | Apache-2.0 |
| Checkov | IaC misconfiguration | Apache-2.0 |
| Syft | SBOM generation | Apache-2.0 |
| FastAPI, Pydantic, SQLAlchemy, Uvicorn | Backend | MIT / BSD |
| Next.js, React, Tailwind CSS, Recharts, Radix UI, SWR, Lucide, Sonner | Frontend | MIT / ISC |
| Vitest, pytest | Tests | MIT |

Scanners are invoked as external programs and are not modified or redistributed by Commitly. Benchmark targets: we45/Vulnerable-Flask-App and OWASP pygoat, cloned at fixed commits for testing only.
