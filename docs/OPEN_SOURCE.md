# Open-source usage

Commitly is built from the open-source projects below. The scanners are **not bundled**: Commitly runs whichever ones you installed, as separate processes, and reads their JSON output.

| Component | Used for | License |
|---|---|---|
| Semgrep Community Edition | Static analysis (SAST) | LGPL-2.1 |
| Gitleaks | Secret detection | MIT |
| Trivy | Dependency vulnerabilities, package inventory, container images | Apache-2.0 |
| Checkov | Infrastructure-as-code checks | Apache-2.0 |
| Syft | SBOM generation | Apache-2.0 |
| FastAPI, Starlette, Pydantic | API layer and validation | MIT |
| Uvicorn | ASGI server | BSD-3-Clause |
| SQLAlchemy | Database layer | MIT |
| packaging | Version comparison for auto-fix | Apache-2.0 / BSD-2-Clause |
| Next.js, React | Frontend | MIT |
| Tailwind CSS | Styling | MIT |
| Radix UI, lucide-react | Accessible UI primitives, icons | MIT, ISC |
| Recharts, SWR, sonner | Charts, data fetching, notifications | MIT |
| pytest, Vitest, Playwright | Tests and browser checks | MIT, MIT, Apache-2.0 |

Vulnerability data comes from Trivy's public database, which aggregates sources such as GitHub Security Advisories and the NVD.

Benchmark targets were public, intentionally vulnerable projects, used only as scan input: OWASP pygoat and Vulnerable-Flask-App.

How AI tools were used to build Commitly is described in [AI_DISCLOSURE.md](AI_DISCLOSURE.md).
