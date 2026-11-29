# vulnerable-shop (SentinelForge sample — INTENTIONALLY INSECURE)

Controlled test cases for the SentinelForge demo. **Do not deploy.** Every credential here is a
fabricated, non-functional placeholder generated for testing; none grants access to anything.

| File | Planted issue | Expected scanner |
|---|---|---|
| app/server.py | SQL injection (f-string into execute) | Semgrep |
| app/server.py | shell=True command injection, pickle, yaml.load, md5, Flask debug | Semgrep |
| app/config.py | Fake API key / password literals | Gitleaks, Semgrep |
| requirements.txt | Old pinned versions with published CVEs | Trivy |
| web/package.json | Old lodash / minimist | Trivy |
| web/render.js | eval, innerHTML, exec with interpolation | Semgrep |
| infra/main.tf | Public S3 bucket, 0.0.0.0/0 SSH | Checkov |
| Dockerfile | Runs as root, no HEALTHCHECK | Checkov |
