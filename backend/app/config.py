from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SF_", env_file=".env", extra="ignore")

    app_name: str = "Commitly"
    # All-in-one deployment: the API also serves the dashboard by proxying non-/api paths to the Next.js server.
    frontend_proxy: str = ""  # e.g. http://127.0.0.1:3000
    # Public demo: load the sample on first start; refuse destructive or resource-heavy actions from strangers.
    public_demo: bool = False
    demo_live_scans: bool = True  # false: public demo serves results baked at build time (app.demo_seed), no new scans
    database_url: str = "sqlite:///./commitly.db"
    cors_origins: str = "http://localhost:3000"
    data_dir: Path = Path("./data")
    max_upload_mb: int = 50
    max_extracted_mb: int = 300
    max_archive_files: int = 20000
    scan_timeout_seconds: int = 300
    max_concurrent_scans: int = 1
    # inprocess: scans run in the API's thread pool. external: scans wait in the database queue for
    # `python -m app.worker` processes (any number, on one or more machines sharing the database).
    worker_mode: str = "inprocess"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5-5"
    anthropic_effort: str = "low"  # low keeps cost down; raise for deeper analysis
    ai_max_context_chars: int = 6000
    demo_mode: bool = False
    api_keys: str = ""  # "name:admin|viewer:secret,..."; empty = local single-user mode
    github_webhook_secret: str = ""  # required to accept GitHub webhooks (HMAC-SHA256)
    github_token: str = ""  # optional: post a commit status on scanned pull requests (repo:status scope)
    pr_max_new_high: int = 0
    alert_webhook_url: str = ""  # optional: Slack incoming webhook or any https endpoint; alerts on verdict changes and failed PR gates
    alert_webhook_secret: str = ""  # optional: HMAC-SHA256 signs each alert (X-Commitly-Signature)
    history_max_commits: int = 500  # git history secret audit: how many recent commits to check
    incremental_pr_scans: bool = True  # PR scans cover only changed files and the scanners those files need
    license_lookup: bool = False  # fill missing licenses from PyPI / npm registries (network; off keeps scans offline)
    risk_weights: str = ""  # JSON overrides for engine.risk.DEFAULT_WEIGHTS
    enabled_scanners: str = "semgrep,gitleaks,trivy,checkov,syft"
    semgrep_config: str = ""  # empty = bundled offline rules; "auto" or "p/default" uses the Semgrep registry
    trivy_offline: bool = False  # true = never download the vulnerability DB (use cached DB only)
    # Optional explicit binary paths, e.g. SF_SCANNER_BIN_GITLEAKS=C:\tools\gitleaks.exe
    scanner_bin_semgrep: str = ""
    scanner_bin_gitleaks: str = ""
    scanner_bin_trivy: str = ""
    scanner_bin_checkov: str = ""
    scanner_bin_syft: str = ""

    def scanner_paths(self) -> dict[str, str]:
        return {k.removeprefix("scanner_bin_"): v for k, v in self.model_dump().items() if k.startswith("scanner_bin_") and v}

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
