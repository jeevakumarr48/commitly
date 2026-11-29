from datetime import datetime
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

T = TypeVar("T")
Criticality = Literal["low", "medium", "high", "critical"]


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class RepositoryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200, pattern=r"^[\w.\- /]+$")
    source_type: Literal["github", "git_url"] = "github"
    url: HttpUrl
    default_branch: str = Field(default="main", max_length=100, pattern=r"^[\w.\-/]+$")
    business_criticality: Criticality = "medium"
    internet_facing: bool = False


class RepositoryUpdate(BaseModel):
    business_criticality: Criticality | None = None
    internet_facing: bool | None = None
    default_branch: str | None = Field(default=None, max_length=100, pattern=r"^[\w.\-/]+$")


class RepositoryOut(ORM):
    id: str
    name: str
    source_type: str
    url: str | None
    default_branch: str
    business_criticality: str
    internet_facing: bool
    is_demo: bool
    security_score: float | None
    release_status: str | None
    last_scan_at: datetime | None
    created_at: datetime


class AuditLogOut(ORM):
    id: str
    created_at: datetime
    actor: str
    action: str
    entity_type: str
    entity_id: str | None
    repository_id: str | None
    details: dict | None


class ScanCreate(BaseModel):
    force: bool = False  # rescan even if the source is unchanged


class ScannerExecutionOut(ORM):
    id: str
    scanner: str
    scanner_version: str | None
    status: str
    duration_ms: int | None
    findings_count: int
    error: str | None


class ScanOut(ORM):
    id: str
    repository_id: str
    status: str
    trigger: str
    commit_sha: str | None
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    summary: dict | None
    created_at: datetime


class ScanDetail(ScanOut):
    executions: list[ScannerExecutionOut]
