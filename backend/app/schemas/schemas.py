"""Pydantic v2 request and response schemas for AI Cloud Security Guardian."""
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
import re

RoleType = Literal["admin", "analyst", "viewer"]
SeverityType = Literal["critical", "high", "medium", "low", "informational"]
FindingStatusType = Literal["open", "in_progress", "resolved", "suppressed", "false_positive"]


# -------- Auth & Users --------

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=150)
    organization_name: str = Field(..., min_length=2, max_length=120)
    job_title: Optional[str] = Field(default=None, max_length=120)

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        if not re.search(r"[A-Za-z]", v) or not re.search(r"\d", v):
            raise ValueError("Password must contain at least one letter and one digit.")
        return v


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16)
    new_password: str = Field(..., min_length=8, max_length=128)


class UserProfileUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    job_title: Optional[str] = Field(default=None, max_length=120)
    current_password: Optional[str] = None
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)


class UserRoleUpdate(BaseModel):
    role: RoleType


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    organization_name: Optional[str] = None
    email: str
    full_name: str
    role: str
    is_active: bool
    job_title: Optional[str] = None
    last_login_at: Optional[datetime] = None
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


# -------- Cloud Accounts --------

class AccountConnectRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    aws_account_id: Optional[str] = Field(default=None, max_length=20)
    role_arn: Optional[str] = Field(default=None, max_length=255)
    external_id: Optional[str] = Field(default=None, max_length=128)
    regions: List[str] = Field(default_factory=lambda: ["us-east-1", "us-west-2"])
    is_demo: bool = False

    @field_validator("role_arn")
    @classmethod
    def reject_root_or_invalid_arn(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if ":root" in v:
            raise ValueError("Root credentials are strictly forbidden. Provide an IAM Role ARN.")
        if not re.match(r"^arn:aws(-cn|-us-gov)?:iam::\d{12}:role/.+$", v):
            raise ValueError("Invalid IAM Role ARN format. Expected arn:aws:iam::<12-digit-account-id>:role/<RoleName>.")
        return v

    @field_validator("aws_account_id")
    @classmethod
    def validate_account_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if not re.match(r"^\d{12}$", v):
            raise ValueError("AWS Account ID must be exactly 12 digits.")
        return v


class CloudRegionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    region_name: str
    is_enabled: bool
    last_scan_status: Optional[str] = None
    last_scanned_at: Optional[datetime] = None


class CloudAccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    aws_account_id: str
    role_arn: Optional[str] = None
    default_region: str
    status: str
    status_message: Optional[str] = None
    is_demo: bool
    read_only: bool
    regions: List[CloudRegionOut] = []
    resource_count: int = 0
    open_findings_count: int = 0
    last_validated_at: Optional[datetime] = None
    last_scanned_at: Optional[datetime] = None
    created_at: datetime


# -------- Resources & Scans --------

class CloudResourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    account_id: str
    account_name: Optional[str] = None
    resource_id: str
    resource_arn: str
    resource_name: str
    resource_type: str
    service: str
    region: str
    exposure: str
    criticality: str
    tags: Dict[str, Any] = {}
    configuration: Dict[str, Any] = {}
    is_demo: bool
    open_findings_count: int = 0
    last_seen_at: datetime


class StartScanRequest(BaseModel):
    account_id: str
    regions: Optional[List[str]] = None
    services: Optional[List[str]] = None


class ScanResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    service: str
    region: str
    status: str
    resources_found: int
    findings_found: int
    duration_ms: int
    error_detail: Optional[str] = None


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    account_id: str
    account_name: Optional[str] = None
    status: str
    scan_mode: str
    execution_backend: str
    regions_scanned: List[str]
    services_scanned: List[str]
    resources_scanned: int
    findings_total: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    security_score: float
    error_message: Optional[str] = None
    is_demo: bool
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime
    results: List[ScanResultOut] = []


# -------- Findings & Rules --------

class SecurityRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    description: str
    resource_type: str
    service: str
    severity: str
    risk_category: str
    remediation_instructions: str
    references: List[Dict[str, str]]
    compliance_mappings: List[str]
    remediation_supported: bool
    is_active: bool


class FindingStatusUpdate(BaseModel):
    status: FindingStatusType
    note: Optional[str] = Field(default=None, max_length=500)


class SecurityFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    account_id: str
    account_name: Optional[str] = None
    resource_db_id: str
    resource_name: Optional[str] = None
    resource_arn: Optional[str] = None
    resource_exposure: Optional[str] = None
    scan_job_id: Optional[str] = None
    rule_id: str
    rule_name: Optional[str] = None
    title: str
    description: str
    severity: str
    risk_category: str
    risk_score: float
    status: str
    region: str
    service: str
    resource_type: str
    evidence: Dict[str, Any]
    remediation_summary: str
    remediation_supported: bool = False
    references: List[Dict[str, str]] = []
    compliance_mappings: List[str] = []
    is_demo: bool
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: Optional[datetime] = None
    created_at: datetime


# -------- AI Analyst --------

class AIAnalyzeRequest(BaseModel):
    finding_id: str


class AIChatRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=2000)
    account_id: Optional[str] = None


# -------- Remediation --------

class RemediationDryRunRequest(BaseModel):
    finding_id: str


class RemediationApproveRequest(BaseModel):
    remediation_id: str
    approval_note: Optional[str] = Field(default=None, max_length=500)


class RemediationExecuteRequest(BaseModel):
    remediation_id: str
    confirm_execution: bool = Field(..., description="Must be true to execute remediation.")


class RemediationActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    finding_id: str
    finding_title: Optional[str] = None
    resource_name: Optional[str] = None
    account_id: str
    action_type: str
    status: str
    expected_impact: str
    before_config: Dict[str, Any]
    after_config: Dict[str, Any]
    preconditions: List[str]
    approval_note: Optional[str] = None
    execution_log: Optional[str] = None
    verified_resolved: Optional[bool] = None
    is_demo: bool
    approved_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None
    created_at: datetime


# -------- Reports --------

class ReportGenerateRequest(BaseModel):
    report_format: Literal["pdf", "csv"]
    title: Optional[str] = Field(default=None, max_length=200)
    account_id: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    severity: Optional[SeverityType] = None


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    account_id: Optional[str] = None
    title: str
    report_format: str
    filters: Dict[str, Any]
    file_size_bytes: int
    includes_demo_data: bool
    created_at: datetime
