from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SF_", env_file=".env", extra="ignore")

    app_name: str = "SentinelForge"
    database_url: str = "sqlite:///./sentinelforge.db"
    cors_origins: str = "http://localhost:3000"
    data_dir: Path = Path("./data")
    max_upload_mb: int = 50
    max_extracted_mb: int = 300
    max_archive_files: int = 20000
    scan_timeout_seconds: int = 300
    max_concurrent_scans: int = 1
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-haiku-5-5"
    ai_max_context_chars: int = 6000
    demo_mode: bool = False

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
