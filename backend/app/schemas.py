from datetime import datetime
from typing import Generic, Literal, TypeVar

from pydantic import model_validator, BaseModel, ConfigDict, Field, HttpUrl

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


class FindingOut(ORM):
    id: str
    repository_id: str
    scanners: list
    rule_id: str
    category: str
    severity: str
    title: str
    file_path: str | None
    line: int | None
    cwe: list | None
    cve: str | None
    package_name: str | None
    package_version: str | None
    fixed_version: str | None
    status: str
    risk_score: float | None
    risk_category: str | None
    occurrences: int
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    is_demo: bool
    reachability: str | None = None  # imported | not_imported | unknown (dependencies only)
    owasp: str | None = None  # OWASP Top 10 (2021) id, e.g. "A03"

    @model_validator(mode="before")
    @classmethod
    def _derived(cls, v):
        if hasattr(v, "risk_factors"):  # ORM row: derive from stored factors and CWE without touching the DB
            from .engine.compliance import owasp_for
            names = {x.get("factor") for x in (v.risk_factors or []) if isinstance(x, dict)}
            reach = ("imported" if "Imported by your code" in names else "not_imported" if "Not imported by your code" in names
                     else "unknown" if v.category in ("dependency",) else None)
            return {**{k: getattr(v, k) for k in cls.model_fields if hasattr(v, k)}, "reachability": reach, "owasp": owasp_for(v)[0]}
        return v


class AIAnalysisOut(ORM):
    id: str
    provider: str
    model: str | None
    output: dict
    confidence: float
    created_at: datetime


class PatchValidationOut(ORM):
    check: str
    result: str
    details: str | None


class SuggestedPatchOut(ORM):
    id: str
    finding_id: str
    provider: str
    summary: str
    explanation: str | None
    diff: str | None
    before_code: str | None
    after_code: str | None
    side_effects: list | None
    validation_requirements: list | None
    confidence: float
    confidence_factors: dict | None
    approval_status: str
    created_at: datetime
    validations: list[PatchValidationOut] = []


class FindingDetail(FindingOut):
    description: str | None
    snippet: str | None
    end_line: int | None
    risk_factors: list | None
    first_scan_id: str | None
    last_scan_id: str | None
    priority: dict | None = None
    analyses: list[AIAnalysisOut] = []
    patches: list[SuggestedPatchOut] = []


class FindingUpdate(BaseModel):
    status: Literal["open", "resolved", "accepted", "false_positive"]
    reason: str = Field(default="", max_length=500)


class AIRequest(BaseModel):
    provider: Literal["auto", "rule_based", "claude"] = "auto"


class PatchDecision(BaseModel):
    decision: Literal["approved", "rejected"]


RuleType = Literal["max_findings", "max_risk", "no_secrets", "require_sbom", "require_scan_complete", "required_scanners", "prohibited_licenses", "license_categories"]
Action = Literal["block", "warn", "require_approval"]


class PolicyIn(BaseModel):
    key: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9\-]*$")
    name: str = Field(min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    rule_type: RuleType
    params: dict = Field(default_factory=dict)
    action: Action = "block"
    enabled: bool = True


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    params: dict | None = None
    action: Action | None = None
    enabled: bool | None = None


class PolicyOut(ORM):
    id: str
    key: str
    name: str
    description: str | None
    rule_type: str
    params: dict
    action: str
    enabled: bool
    version: int
    updated_at: datetime


class SimulateRequest(BaseModel):
    repository_id: str
    params: dict | None = None  # try different parameters without saving
    action: Action | None = None


class PolicyDecisionOut(ORM):
    policy_id: str | None
    policy_key: str
    policy_version: int
    result: str
    reason: str
    evidence: dict
    finding_ids: list
    created_at: datetime


class ReleaseEvaluationOut(ORM):
    id: str
    repository_id: str
    scan_id: str | None
    status: str
    readiness_score: float
    reasons: list
    is_simulation: bool
    created_at: datetime
    decisions: list[PolicyDecisionOut] = []
