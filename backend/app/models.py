"""SQLAlchemy models. Portable across SQLite (dev) and PostgreSQL (optional)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------- identity
class Team(TimestampMixin, Base):
    __tablename__ = "teams"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    users: Mapped[list[User]] = relationship(back_populates="team")


class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20), default="admin")  # admin | analyst | viewer
    api_token_hash: Mapped[str | None] = mapped_column(String(128), unique=True)
    team_id: Mapped[str | None] = mapped_column(ForeignKey("teams.id", ondelete="SET NULL"))
    team: Mapped[Team | None] = relationship(back_populates="users")


# ---------------------------------------------------------------- repositories & scans
class Repository(TimestampMixin, Base):
    __tablename__ = "repositories"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200), index=True)
    source_type: Mapped[str] = mapped_column(String(20))  # github | git_url | zip
    url: Mapped[str | None] = mapped_column(String(500))
    default_branch: Mapped[str] = mapped_column(String(100), default="main")
    business_criticality: Mapped[str] = mapped_column(String(20), default="medium")  # low|medium|high|critical
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    workspace_path: Mapped[str | None] = mapped_column(String(500))  # extracted source location
    team_id: Mapped[str | None] = mapped_column(ForeignKey("teams.id", ondelete="SET NULL"))
    security_score: Mapped[float | None] = mapped_column(Float)
    release_status: Mapped[str | None] = mapped_column(String(30))  # ready | warnings | blocked
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    scans: Mapped[list[ScanJob]] = relationship(back_populates="repository", cascade="all, delete-orphan")
    findings: Mapped[list[Finding]] = relationship(back_populates="repository", cascade="all, delete-orphan")


class ScanJob(TimestampMixin, Base):
    __tablename__ = "scan_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)  # queued|running|completed|partial|failed
    trigger: Mapped[str] = mapped_column(String(20), default="manual")  # manual | webhook | ci | pull_request | container
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    content_hash: Mapped[str | None] = mapped_column(String(64))  # for skipping unchanged sources
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict | None] = mapped_column(JSON)

    repository: Mapped[Repository] = relationship(back_populates="scans")
    executions: Mapped[list[ScannerExecution]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class ScannerExecution(TimestampMixin, Base):
    __tablename__ = "scanner_executions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    scanner: Mapped[str] = mapped_column(String(40))
    scanner_version: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|running|succeeded|failed|unavailable|timeout|skipped
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)

    scan: Mapped[ScanJob] = relationship(back_populates="executions")
    result: Mapped[ScannerResult | None] = relationship(back_populates="execution", cascade="all, delete-orphan", uselist=False)


class ScannerResult(TimestampMixin, Base):
    """Raw (redacted, size-capped) scanner output kept for inspection."""
    __tablename__ = "scanner_results"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    execution_id: Mapped[str] = mapped_column(ForeignKey("scanner_executions.id", ondelete="CASCADE"), unique=True)
    format: Mapped[str] = mapped_column(String(20), default="json")
    raw_output: Mapped[str] = mapped_column(Text)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    execution: Mapped[ScannerExecution] = relationship(back_populates="result")


# ---------------------------------------------------------------- findings
class Vulnerability(TimestampMixin, Base):
    """Known vulnerability identifiers (CVE/GHSA) as reported by scanners. No external feeds."""
    __tablename__ = "vulnerabilities"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    identifier: Mapped[str] = mapped_column(String(80), unique=True)  # CVE-2024-1234
    title: Mapped[str | None] = mapped_column(String(500))
    severity: Mapped[str | None] = mapped_column(String(20))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    references: Mapped[list | None] = mapped_column(JSON)


class Finding(TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("repository_id", "fingerprint", name="uq_finding_repo_fingerprint"),
        Index("ix_findings_repo_status_sev", "repository_id", "status", "severity"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    first_scan_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    last_scan_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    vulnerability_id: Mapped[str | None] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="SET NULL"))
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    scanners: Mapped[list] = mapped_column(JSON, default=list)  # every scanner that reported it
    rule_id: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(40), index=True)  # sast|secret|dependency|iac|container|license
    severity: Mapped[str] = mapped_column(String(20), index=True)  # critical|high|medium|low|info
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    file_path: Mapped[str | None] = mapped_column(String(1000))
    line: Mapped[int | None] = mapped_column(Integer)
    end_line: Mapped[int | None] = mapped_column(Integer)
    snippet: Mapped[str | None] = mapped_column(Text)  # secrets are redacted before storage
    cwe: Mapped[list | None] = mapped_column(JSON)
    cve: Mapped[str | None] = mapped_column(String(80), index=True)
    package_name: Mapped[str | None] = mapped_column(String(300))
    package_version: Mapped[str | None] = mapped_column(String(100))
    fixed_version: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open|resolved|accepted|false_positive
    risk_score: Mapped[float | None] = mapped_column(Float, index=True)
    risk_category: Mapped[str | None] = mapped_column(String(20))
    risk_factors: Mapped[list | None] = mapped_column(JSON)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)

    repository: Mapped[Repository] = relationship(back_populates="findings")
    vulnerability: Mapped[Vulnerability | None] = relationship()


# ---------------------------------------------------------------- supply chain
class Dependency(TimestampMixin, Base):
    __tablename__ = "dependencies"
    __table_args__ = (Index("ix_dep_repo_scan", "repository_id", "scan_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(300))
    version: Mapped[str | None] = mapped_column(String(100))
    ecosystem: Mapped[str | None] = mapped_column(String(40))
    license: Mapped[str | None] = mapped_column(String(200))
    manifest_path: Mapped[str | None] = mapped_column(String(1000))
    direct: Mapped[bool | None] = mapped_column(Boolean)
    vulnerability_count: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(40))  # scanner that reported it


class SBOMComponent(TimestampMixin, Base):
    __tablename__ = "sbom_components"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(300))
    version: Mapped[str | None] = mapped_column(String(100))
    purl: Mapped[str | None] = mapped_column(String(600))
    type: Mapped[str | None] = mapped_column(String(40))
    licenses: Mapped[list | None] = mapped_column(JSON)


# ---------------------------------------------------------------- policy & release
class Policy(TimestampMixin, Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(80), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    rule_type: Mapped[str] = mapped_column(String(40))  # max_severity_count | no_secrets | require_sbom | ...
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    action: Mapped[str] = mapped_column(String(20), default="block")  # block | warn | require_approval
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(Integer, default=1)


class ReleaseEvaluation(TimestampMixin, Base):
    __tablename__ = "release_evaluations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(20))  # ready | warnings | blocked
    readiness_score: Mapped[float] = mapped_column(Float)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    is_simulation: Mapped[bool] = mapped_column(Boolean, default=False)
    decisions: Mapped[list[PolicyDecision]] = relationship(back_populates="evaluation", cascade="all, delete-orphan")


class PolicyDecision(TimestampMixin, Base):
    __tablename__ = "policy_decisions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    evaluation_id: Mapped[str] = mapped_column(ForeignKey("release_evaluations.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[str | None] = mapped_column(ForeignKey("policies.id", ondelete="SET NULL"))
    policy_key: Mapped[str] = mapped_column(String(80))
    policy_version: Mapped[int] = mapped_column(Integer)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    result: Mapped[str] = mapped_column(String(20))  # pass | fail | warn | not_applicable
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    evaluation: Mapped[ReleaseEvaluation] = relationship(back_populates="decisions")


# ---------------------------------------------------------------- AI & remediation
class AIAnalysis(TimestampMixin, Base):
    __tablename__ = "ai_analyses"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40))  # rule_based | claude | local
    model: Mapped[str | None] = mapped_column(String(80))
    cache_key: Mapped[str] = mapped_column(String(64), index=True)
    output: Mapped[dict] = mapped_column(JSON)
    confidence: Mapped[float] = mapped_column(Float)
    input_chars: Mapped[int] = mapped_column(Integer, default=0)


class SuggestedPatch(TimestampMixin, Base):
    __tablename__ = "suggested_patches"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40))
    summary: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str | None] = mapped_column(Text)
    diff: Mapped[str | None] = mapped_column(Text)
    before_code: Mapped[str | None] = mapped_column(Text)
    after_code: Mapped[str | None] = mapped_column(Text)
    side_effects: Mapped[list | None] = mapped_column(JSON)
    validation_requirements: Mapped[list | None] = mapped_column(JSON)
    confidence: Mapped[float] = mapped_column(Float)
    confidence_factors: Mapped[dict | None] = mapped_column(JSON)
    approval_status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|rejected
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class PatchValidation(TimestampMixin, Base):
    __tablename__ = "patch_validations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    patch_id: Mapped[str] = mapped_column(ForeignKey("suggested_patches.id", ondelete="CASCADE"), index=True)
    check: Mapped[str] = mapped_column(String(60))  # applies_cleanly | syntax | rescan_rule
    result: Mapped[str] = mapped_column(String(20))  # pass | fail | skipped
    details: Mapped[str | None] = mapped_column(Text)


# ---------------------------------------------------------------- governance
class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(255), default="system")
    action: Mapped[str] = mapped_column(String(80), index=True)  # e.g. scan.started, finding.resolved
    entity_type: Mapped[str] = mapped_column(String(40), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(32), index=True)
    repository_id: Mapped[str | None] = mapped_column(String(32), index=True)
    details: Mapped[dict | None] = mapped_column(JSON)


class Notification(TimestampMixin, Base):
    __tablename__ = "notifications"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    level: Mapped[str] = mapped_column(String(20), default="info")
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[str | None] = mapped_column(Text)
    link: Mapped[str | None] = mapped_column(String(500))
    read: Mapped[bool] = mapped_column(Boolean, default=False)


class EventLog(Base):
    """Cross-process event relay: scan workers in other processes append here, the API tails it into the
    in-memory bus that feeds Server-Sent Events. Rows are pruned after an hour."""
    __tablename__ = "event_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    type: Mapped[str] = mapped_column(String(60))
    repository_id: Mapped[str | None] = mapped_column(String(32))
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class HistoryAudit(TimestampMixin, Base):
    """Secrets found anywhere in recent git history, including ones later deleted from the code.
    Kept apart from findings: a deleted key no longer affects the code's verdict, but it is still leaked and must be rotated."""
    __tablename__ = "history_audits"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="running")  # running | completed | failed
    commits_scanned: Mapped[int | None] = mapped_column(Integer)
    max_commits: Mapped[int | None] = mapped_column(Integer)
    items: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
