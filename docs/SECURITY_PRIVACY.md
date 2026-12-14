# Security and privacy

Commitly handles source code and secrets, so it is designed to keep both on the machine that runs it.

## Data handling

| Data | Where it goes | Retention |
|---|---|---|
| Uploaded or cloned source code | The local workspace folder (`SF_DATA_DIR/workspaces`) only. It is never executed, and never sent anywhere by default | Replaced on each new upload or clone; deleted with the repository |
| Scanner raw output | Local database, after secret redaction, capped at 2 MB per scanner | Until the repository is deleted |
| Detected secrets | **Never stored in clear text.** Code snippets have string literals on secret lines replaced with `[REDACTED]`, and known token formats (AWS, GitHub, Slack, Google, JWT, private keys, `password=` patterns) are masked in all stored text and logs | n/a |
| Live events | Kept in memory only (last 200). They carry counts, severities and finding titles, never code or secret values | Lost on restart |
| Audit log | Local database: who did what and when | Until exported or deleted by an operator |

**External network calls happen only when you configure them:**
- `git clone` of a repository you registered.
- Trivy downloading its public vulnerability database.
- The Claude API, only if `SF_ANTHROPIC_API_KEY` is set and a user clicks **Analyze** or **Suggest fix**.
- GitHub commit statuses, only if `SF_GITHUB_TOKEN` is set.
- Alerts, only if `SF_ALERT_WEBHOOK_URL` is set (https only). They carry repository names, verdicts, scores, counts and policy reasons, pass through the secret redactor, and never include code or finding evidence. The URL stays on the server; the browser only sees whether alerts are on. `SF_ALERT_WEBHOOK_SECRET` adds an HMAC-SHA256 signature.
- The git-history secret check clones the registered repository again with more depth (`SF_HISTORY_MAX_COMMITS`, default 500) into a temporary folder that is deleted afterwards. Gitleaks runs with `--redact`; only rule, file, line, short commit id, date and the commit message's first line (redacted) are stored. Uploaded ZIP files are never treated as git repositories, because an uploaded `.git/config` could make git run commands.
- An auto-fix pull request, only if `SF_GITHUB_TOKEN` is set and an admin clicks **Open pull request**. It writes to a new `commitly/autofix-*` branch, skips any file that changed on GitHub since the scan, and never merges or writes to the default branch.

Semgrep runs with `--metrics=off` and offline rules. No telemetry is collected by Commitly. License lookups (`SF_LICENSE_LOOKUP`, off by default) send only package names and versions from the dependency inventory to pypi.org and registry.npmjs.org; names are validated and URL-encoded, and no source code leaves the host.

### What is sent to the Claude API (only when enabled and requested)
The minimum needed to explain one finding:
- the finding's metadata (rule, CWE or CVE, severity, file and line);
- a redacted snippet of up to about 15 lines;
- the names of the repository's manifest files;
- the repository's two context flags.

The total is capped by `SF_AI_MAX_CONTEXT_CHARS` (default 6,000 characters). Whole files or repositories are never sent. Results are cached so the same question is not sent twice. Without an API key, all analysis is done by the local rule-based engine.

## Threat model and controls

| Threat | Control |
|---|---|
| Malicious archive (path traversal, absolute paths, symlinks, zip bomb) | Streaming upload with a size cap; extraction rejects `..` and absolute paths, skips symlinks, enforces total size and file-count limits (tested) |
| Code execution from a scanned repo | Repository code is never run. Scanners are invoked with argument lists (no shell), a minimal environment, per-scanner timeouts, and git hooks, submodules and LFS disabled on clone |
| Command injection via branch names or URLs | Branch names are validated (`^[\w.\-/]+$`). Only `https://` URLs are accepted, and webhook PR heads only from `https://github.com/` |
| Forged or replayed webhooks | HMAC-SHA256 over the raw body, compared in constant time; the endpoint is disabled without a secret; delivery ids are de-duplicated; 2 MB body cap |
| Unauthorized API access | Optional API keys with admin and viewer roles (least privilege); constant-time digest comparison; CORS restricted to configured origins; keys never placed in URLs |
| Prompt injection through repository content | Repository text is wrapped as `<untrusted_repository_evidence>` and the system prompt says to treat it as data. Output must match a JSON schema and is validated again. AI cannot change finding status, policies or release decisions |
| Unsafe automated changes | Patches are suggestions only: statically validated, never applied, committed or merged. A human approves |
| A PR hiding issues by changing main-line state | PR scans are read-only with respect to findings and release decisions |
| Leaking internals in errors | A central exception handler logs server-side and returns a generic 500 |
| Secrets in Commitly's own code | Configuration only through `SF_*` environment variables; `.env` is git-ignored; the sample app's credentials are fabricated and labeled |

## Recommended production settings
- Set `SF_API_KEYS`, with a viewer key for dashboards and an admin key for operators.
- Serve behind HTTPS (a reverse proxy), set `SF_CORS_ORIGINS` to the dashboard's origin, and set `SF_GITHUB_WEBHOOK_SECRET` to a long random value.
- Use PostgreSQL for multiple users, and back up the data directory.
- Give `SF_GITHUB_TOKEN` the least it needs: a fine-grained token for the chosen repositories with "Commit statuses: write", plus "Contents: write" and "Pull requests: write" only if you want auto-fix pull requests. Protect the default branch so even a misused token cannot push to it.

**Pre-commit hook:** runs locally and makes no network calls. It reads staged content only, prints file, line and rule but never a secret's value, and never overwrites an existing hook.

**Worker processes:** they need only database access, never the API's keys. Progress events in the database carry the same redacted data as the live stream, and are pruned after an hour.

## Known limitations
- No SSO, per-user accounts or multi-tenant isolation. Access is per API key.
- The event bus is in-process, so it serves one API process. Use Redis pub/sub for several replicas (not implemented).
- Findings and audit data are not encrypted at rest. Rely on disk encryption.

Please report vulnerabilities privately to the maintainers rather than in a public issue.
