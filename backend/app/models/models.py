"""SQLAlchemy ORM models for all 15 normalized CSPM database tables plus reports."""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    users: Mapped[List["User"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    cloud_accounts: Mapped[List["CloudAccount"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), default="analyst", nullable=False)  # admin | analyst | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    job_title: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    reset_token_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reset_token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="users")


class CloudAccount(Base):
    __tablename__ = "cloud_accounts"
    __table_args__ = (
        UniqueConstraint("organization_id", "aws_account_id", name="uq_org_aws_account"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    aws_account_id: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    role_arn: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    external_id_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    default_region: Mapped[str] = mapped_column(String(40), default="us-east-1", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="connected", nullable=False)  # connected | error | pending | disconnected
    status_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_validated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="cloud_accounts")
    regions: Mapped[List["CloudRegion"]] = relationship(back_populates="account", cascade="all, delete-orphan")
    resources: Mapped[List["CloudResource"]] = relationship(back_populates="account", cascade="all, delete-orphan")
    scan_jobs: Mapped[List["ScanJob"]] = relationship(back_populates="account", cascade="all, delete-orphan")
    findings: Mapped[List["SecurityFinding"]] = relationship(back_populates="account", cascade="all, delete-orphan")


class CloudRegion(Base):
    __tablename__ = "cloud_regions"
    __table_args__ = (
        UniqueConstraint("account_id", "region_name", name="uq_account_region"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    region_name: Mapped[str] = mapped_column(String(40), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_scan_status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    account: Mapped["CloudAccount"] = relationship(back_populates="regions")


class CloudResource(Base):
    __tablename__ = "cloud_resources"
    __table_args__ = (
        UniqueConstraint("account_id", "resource_arn", name="uq_account_resource_arn"),
        Index("ix_resource_org_type_region", "organization_id", "resource_type", "region"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_arn: Mapped[str] = mapped_column(String(512), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(60), index=True, nullable=False)  # s3_bucket | ec2_instance | security_group | iam_user | iam_policy | cloudtrail
    service: Mapped[str] = mapped_column(String(40), index=True, nullable=False)  # s3 | ec2 | iam | cloudtrail
    region: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    exposure: Mapped[str] = mapped_column(String(30), default="private", nullable=False)  # public | internet_facing | internal | private
    criticality: Mapped[str] = mapped_column(String(30), default="medium", nullable=False)  # critical | high | medium | low
    tags: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    configuration: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    account: Mapped["CloudAccount"] = relationship(back_populates="resources")
    findings: Mapped[List["SecurityFinding"]] = relationship(back_populates="resource", cascade="all, delete-orphan")


class SecurityRule(Base):
    __tablename__ = "security_rules"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)  # e.g., AWS-S3-001
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(60), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # critical | high | medium | low | informational
    risk_category: Mapped[str] = mapped_column(String(80), nullable=False)
    remediation_instructions: Mapped[str] = mapped_column(Text, nullable=False)
    references: Mapped[List[Dict[str, str]]] = mapped_column(JSON, default=list, nullable=False)
    compliance_mappings: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    remediation_supported: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    triggered_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="pending", index=True, nullable=False)  # pending | running | completed | completed_with_errors | failed
    scan_mode: Mapped[str] = mapped_column(String(20), default="live", nullable=False)  # live | demo
    execution_backend: Mapped[str] = mapped_column(String(20), default="local", nullable=False)  # celery | local
    regions_scanned: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    services_scanned: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    resources_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    info_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    security_score: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    account: Mapped["CloudAccount"] = relationship(back_populates="scan_jobs")
    results: Mapped[List["ScanResult"]] = relationship(back_populates="scan_job", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(40), nullable=False)
    region: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)  # success | partial | error | skipped
    resources_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan_job: Mapped["ScanJob"] = relationship(back_populates="results")


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        Index("ix_findings_org_sev_status", "organization_id", "severity", "status"),
        Index("ix_findings_account_rule_resource", "account_id", "rule_id", "resource_db_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    resource_db_id: Mapped[str] = mapped_column(ForeignKey("cloud_resources.id", ondelete="CASCADE"), index=True, nullable=False)
    scan_job_id: Mapped[Optional[str]] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), index=True, nullable=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey("security_rules.id", ondelete="RESTRICT"), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    risk_category: Mapped[str] = mapped_column(String(80), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)  # 0-100 finding severity score
    status: Mapped[str] = mapped_column(String(30), default="open", index=True, nullable=False)  # open | in_progress | resolved | suppressed | false_positive
    region: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    service: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(60), index=True, nullable=False)
    evidence: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    remediation_summary: Mapped[str] = mapped_column(Text, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    account: Mapped["CloudAccount"] = relationship(back_populates="findings")
    resource: Mapped["CloudResource"] = relationship(back_populates="findings")
    rule: Mapped["SecurityRule"] = relationship()


class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    action_type: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="dry_run", index=True, nullable=False)  # dry_run | approved | executed | failed | rejected
    expected_impact: Mapped[str] = mapped_column(Text, nullable=False)
    before_config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    after_config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    preconditions: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    requested_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    executed_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approval_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    execution_log: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    verified_resolved: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    finding: Mapped["SecurityFinding"] = relationship()


class ComplianceControl(Base):
    __tablename__ = "compliance_controls"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)  # e.g., CIS-AWS-2.1.5
    framework: Mapped[str] = mapped_column(String(60), index=True, nullable=False)  # CIS AWS | NIST CSF | AWS Well-Architected | ISO 27001
    control_code: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    mapped_rule_ids: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    is_automated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)


class ComplianceResult(Base):
    __tablename__ = "compliance_results"
    __table_args__ = (
        UniqueConstraint("account_id", "control_id", name="uq_account_compliance_control"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True, nullable=False)
    control_id: Mapped[str] = mapped_column(ForeignKey("compliance_controls.id", ondelete="CASCADE"), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(30), index=True, nullable=False)  # pass | fail | not_evaluated
    failed_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    affected_resource_ids: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    control: Mapped["ComplianceControl"] = relationship()


class AIAnalysisHistory(Base):
    __tablename__ = "ai_analysis_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    finding_id: Mapped[Optional[str]] = mapped_column(ForeignKey("security_findings.id", ondelete="SET NULL"), index=True, nullable=True)
    interaction_type: Mapped[str] = mapped_column(String(30), nullable=False)  # finding_analysis | chat
    provider: Mapped[str] = mapped_column(String(40), nullable=False)  # gemini | fallback_deterministic
    model_name: Mapped[str] = mapped_column(String(80), nullable=False)
    prompt_summary: Mapped[str] = mapped_column(Text, nullable=False)
    response_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)  # critical | warning | info | success
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=True)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(60), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class GeneratedReport(Base):
    __tablename__ = "generated_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    account_id: Mapped[Optional[str]] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="SET NULL"), nullable=True)
    generated_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_format: Mapped[str] = mapped_column(String(10), nullable=False)  # pdf | csv
    filters: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    includes_demo_data: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
