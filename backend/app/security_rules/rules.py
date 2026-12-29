"""Built-in deterministic security rules for AWS S3, IAM, EC2/Security Groups, and CloudTrail."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.security_rules.registry import register_rule


def _ensure_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ============================================================
# S3 SECURITY RULES
# ============================================================

@register_rule(
    id="AWS-S3-001",
    name="S3 Bucket Publicly Accessible",
    description="S3 bucket allows public access via missing Block Public Access settings, public ACL grants, or public bucket policy status.",
    resource_type="s3_bucket",
    service="s3",
    severity="critical",
    risk_category="Data Exposure",
    remediation_instructions="Enable all four S3 Block Public Access settings (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets) at the bucket and account level, and remove public ACL grants.",
    references=[
        {"title": "AWS S3 Block Public Access", "url": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"},
        {"title": "CIS AWS Foundations Benchmark 2.1.5", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-2.1.5", "NIST-PR.AC-3", "WAR-SEC07", "ISO-A.9.4.1"],
    remediation_supported=True,
    exploitability=0.95,
    business_impact=0.95,
)
def check_s3_public_access(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    pab = cfg.get("public_access_block") or {}
    all_blocked = all([
        pab.get("BlockPublicAcls", False),
        pab.get("IgnorePublicAcls", False),
        pab.get("BlockPublicPolicy", False),
        pab.get("RestrictPublicBuckets", False),
    ])
    public_acl = bool(cfg.get("public_acl_grants"))
    policy_public = bool(cfg.get("policy_is_public"))
    if not all_blocked or public_acl or policy_public:
        return {
            "public_access_block": pab,
            "public_acl_grants": cfg.get("public_acl_grants", []),
            "policy_is_public": policy_public,
            "reason": "One or more public access controls are disabled or grant public access.",
        }
    return None


@register_rule(
    id="AWS-S3-002",
    name="S3 Bucket Default Encryption Disabled",
    description="S3 bucket does not have server-side default encryption (SSE-S3 or SSE-KMS) enabled.",
    resource_type="s3_bucket",
    service="s3",
    severity="high",
    risk_category="Data Protection",
    remediation_instructions="Enable default server-side encryption on the S3 bucket using AES-256 (SSE-S3) or preferably AWS KMS (SSE-KMS) with a customer-managed key.",
    references=[
        {"title": "AWS S3 Default Encryption", "url": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html"},
    ],
    compliance_mappings=["CIS-AWS-2.1.1", "NIST-PR.DS-1", "WAR-SEC08", "ISO-A.10.1.1"],
    remediation_supported=True,
    exploitability=0.55,
    business_impact=0.80,
)
def check_s3_encryption(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("encryption_enabled"):
        return {
            "encryption_enabled": False,
            "sse_algorithm": cfg.get("sse_algorithm"),
            "reason": "No server-side encryption configuration found on bucket.",
        }
    return None


@register_rule(
    id="AWS-S3-003",
    name="S3 Bucket Versioning Disabled",
    description="S3 bucket versioning is not enabled, increasing risk of accidental deletion or ransomware overwrite without recovery.",
    resource_type="s3_bucket",
    service="s3",
    severity="medium",
    risk_category="Resilience & Recovery",
    remediation_instructions="Enable S3 Versioning on the bucket to preserve object history and consider MFA Delete for critical buckets.",
    references=[
        {"title": "AWS S3 Versioning", "url": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html"},
    ],
    compliance_mappings=["CIS-AWS-2.1.3", "NIST-PR.DS-4", "ISO-A.12.3.1"],
    remediation_supported=True,
    exploitability=0.35,
    business_impact=0.60,
)
def check_s3_versioning(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if cfg.get("versioning_status") != "Enabled":
        return {
            "versioning_status": cfg.get("versioning_status", "Suspended/Disabled"),
            "reason": "Bucket versioning is not set to Enabled.",
        }
    return None


@register_rule(
    id="AWS-S3-004",
    name="Insecure S3 Bucket Policy (Wildcard Principal or Missing TLS)",
    description="S3 bucket policy permits wildcard principal actions or does not enforce HTTPS (aws:SecureTransport).",
    resource_type="s3_bucket",
    service="s3",
    severity="high",
    risk_category="Access Control",
    remediation_instructions="Restrict Principal values to specific AWS accounts/IAM roles and add a Deny statement when aws:SecureTransport is false.",
    references=[
        {"title": "S3 Bucket Policy Examples", "url": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html"},
    ],
    compliance_mappings=["CIS-AWS-2.1.2", "NIST-PR.DS-2", "WAR-SEC09", "ISO-A.13.1.1"],
    remediation_supported=False,
    exploitability=0.80,
    business_impact=0.85,
)
def check_s3_bucket_policy(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    issues = []
    policy = cfg.get("bucket_policy")
    if isinstance(policy, dict):
        statements = _ensure_list(policy.get("Statement"))
        has_tls_deny = False
        for stmt in statements:
            if not isinstance(stmt, dict):
                continue
            effect = stmt.get("Effect")
            principal = stmt.get("Principal")
            cond = stmt.get("Condition") or {}
            if effect == "Allow" and (principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")):
                if not cond:
                    issues.append("Unconditional Allow statement grants access to Principal '*'.")
            if effect == "Deny":
                bool_cond = cond.get("Bool") or {}
                if str(bool_cond.get("aws:SecureTransport", "")).lower() == "false":
                    has_tls_deny = True
        if not has_tls_deny:
            issues.append("Bucket policy does not explicitly deny non-HTTPS requests (aws:SecureTransport=false).")
    elif not cfg.get("enforce_tls", False):
        issues.append("No bucket policy enforcing TLS-only transport (aws:SecureTransport).")
    if issues:
        return {"issues": issues, "has_bucket_policy": bool(policy)}
    return None


@register_rule(
    id="AWS-S3-005",
    name="S3 Server Access Logging Disabled",
    description="S3 bucket does not record server access logs, limiting forensic investigation and anomaly detection.",
    resource_type="s3_bucket",
    service="s3",
    severity="low",
    risk_category="Logging & Monitoring",
    remediation_instructions="Enable S3 server access logging to a dedicated, encrypted logging bucket or enable CloudTrail S3 data events.",
    references=[
        {"title": "AWS S3 Server Access Logging", "url": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html"},
    ],
    compliance_mappings=["CIS-AWS-3.6", "NIST-DE.AE-3", "WAR-SEC04", "ISO-A.12.4.1"],
    remediation_supported=False,
    exploitability=0.25,
    business_impact=0.45,
)
def check_s3_access_logging(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("logging_enabled"):
        return {"logging_enabled": False, "reason": "Server access logging target bucket is not configured."}
    return None


# ============================================================
# IAM SECURITY RULES
# ============================================================

@register_rule(
    id="AWS-IAM-001",
    name="IAM User Missing MFA",
    description="Privileged or console-enabled IAM user does not have Multi-Factor Authentication (MFA) enabled.",
    resource_type="iam_user",
    service="iam",
    severity="critical",
    risk_category="Identity & Access",
    remediation_instructions="Immediately enforce hardware or virtual MFA for this IAM user, or migrate human users to AWS IAM Identity Center with SSO and MFA.",
    references=[
        {"title": "AWS IAM MFA Best Practices", "url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html"},
        {"title": "CIS AWS Benchmark 1.10", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-1.10", "NIST-PR.AC-7", "WAR-SEC02", "ISO-A.9.4.2"],
    remediation_supported=False,
    exploitability=0.90,
    business_impact=0.95,
)
def check_iam_mfa(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    has_console = cfg.get("has_console_access", False)
    is_privileged = cfg.get("has_admin_access", False) or bool(cfg.get("privileged_policies"))
    if not cfg.get("mfa_enabled", False) and (has_console or is_privileged):
        return {
            "mfa_enabled": False,
            "has_console_access": has_console,
            "is_privileged": is_privileged,
            "reason": "Console or privileged IAM user lacks MFA protection.",
        }
    return None


@register_rule(
    id="AWS-IAM-002",
    name="Risky AdministratorAccess Policy Attached to IAM User",
    description="Full AdministratorAccess policy is directly attached to an IAM user, violating least-privilege principles.",
    resource_type="iam_user",
    service="iam",
    severity="high",
    risk_category="Privilege Escalation",
    remediation_instructions="Replace direct AdministratorAccess with scoped job-function IAM policies attached to groups or temporary IAM Identity Center roles.",
    references=[
        {"title": "Grant Least Privilege", "url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege"},
    ],
    compliance_mappings=["CIS-AWS-1.15", "NIST-PR.AC-4", "WAR-SEC03", "ISO-A.9.2.3"],
    remediation_supported=False,
    exploitability=0.80,
    business_impact=0.95,
)
def check_iam_admin_access(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    attached = _ensure_list(cfg.get("attached_policies"))
    admin_hits = [p for p in attached if "AdministratorAccess" in str(p)]
    if admin_hits or cfg.get("has_admin_access"):
        return {
            "attached_policies": attached,
            "admin_policies": admin_hits,
            "reason": "Direct AdministratorAccess privilege detected on IAM user.",
        }
    return None


@register_rule(
    id="AWS-IAM-003",
    name="Unused or Stale IAM Access Keys",
    description="Active IAM access keys have not been used in 90 or more days, or exceed recommended key rotation age.",
    resource_type="iam_user",
    service="iam",
    severity="medium",
    risk_category="Credential Hygiene",
    remediation_instructions="Deactivate and delete unused access keys. Prefer temporary STS role credentials over long-lived IAM user keys.",
    references=[
        {"title": "Rotating Access Keys", "url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"},
    ],
    compliance_mappings=["CIS-AWS-1.12", "CIS-AWS-1.14", "NIST-PR.AC-1", "ISO-A.9.2.6"],
    remediation_supported=False,
    exploitability=0.50,
    business_impact=0.65,
)
def check_iam_unused_keys(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    stale = []
    now = datetime.now(timezone.utc)
    for key in _ensure_list(cfg.get("access_keys")):
        if key.get("status") != "Active":
            continue
        days_unused = key.get("days_since_last_used")
        age_days = key.get("age_days")
        if days_unused is not None and days_unused >= 90:
            stale.append({"key_id_suffix": str(key.get("access_key_id", ""))[-4:], "days_since_last_used": days_unused, "issue": "unused_90d"})
        elif age_days is not None and age_days >= 90:
            stale.append({"key_id_suffix": str(key.get("access_key_id", ""))[-4:], "age_days": age_days, "issue": "rotation_overdue_90d"})
        elif key.get("last_used_date") is None and age_days and age_days >= 30:
            stale.append({"key_id_suffix": str(key.get("access_key_id", ""))[-4:], "age_days": age_days, "issue": "never_used"})
    if stale:
        return {"stale_keys": stale, "checked_at": now.isoformat()}
    return None


@register_rule(
    id="AWS-IAM-004",
    name="Overly Permissive IAM Policy (Full Admin Wildcard)",
    description="Customer-managed IAM policy grants full '*:*' Action and '*' Resource permissions.",
    resource_type="iam_policy",
    service="iam",
    severity="critical",
    risk_category="Privilege Escalation",
    remediation_instructions="Remove wildcard Action '*' and Resource '*' statements. Use IAM Access Analyzer policy generation to scope permissions to exact actions and resource ARNs.",
    references=[
        {"title": "CIS AWS Benchmark 1.16", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-1.16", "NIST-PR.AC-4", "WAR-SEC03", "ISO-A.9.2.3"],
    remediation_supported=False,
    exploitability=0.90,
    business_impact=0.98,
)
def check_iam_full_wildcard_policy(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    doc = cfg.get("document") or {}
    hits = []
    for stmt in _ensure_list(doc.get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        actions = _ensure_list(stmt.get("Action"))
        resources = _ensure_list(stmt.get("Resource"))
        if ("*" in actions or "*:*" in actions) and "*" in resources:
            hits.append({"Action": actions, "Resource": resources})
    if hits:
        return {"wildcard_statements": hits, "attachment_count": cfg.get("attachment_count", 0)}
    return None


@register_rule(
    id="AWS-IAM-005",
    name="IAM Policy Uses Wildcard Service Actions",
    description="IAM policy contains broad service wildcard actions (e.g., s3:*, iam:*, ec2:*) over all resources.",
    resource_type="iam_policy",
    service="iam",
    severity="high",
    risk_category="Access Control",
    remediation_instructions="Replace broad wildcards with explicit required actions and scope Resource ARNs to specific buckets, instances, or prefixes.",
    references=[
        {"title": "AWS IAM Policy Evaluation Logic", "url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"},
    ],
    compliance_mappings=["NIST-PR.AC-4", "WAR-SEC03", "ISO-A.9.4.1"],
    remediation_supported=False,
    exploitability=0.70,
    business_impact=0.80,
)
def check_iam_service_wildcards(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    doc = cfg.get("document") or {}
    broad = []
    for stmt in _ensure_list(doc.get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _ensure_list(stmt.get("Action"))]
        resources = [str(r) for r in _ensure_list(stmt.get("Resource"))]
        if "*" in actions or "*:*" in actions:
            continue  # Handled by AWS-IAM-004
        wild_actions = [a for a in actions if a.endswith(":*") and "*" in resources]
        if wild_actions:
            broad.append({"actions": wild_actions, "resource": resources})
    if broad:
        return {"broad_statements": broad}
    return None


# ============================================================
# EC2 & SECURITY GROUP RULES
# ============================================================

@register_rule(
    id="AWS-EC2-001",
    name="Unrestricted SSH Access (Port 22 Open to 0.0.0.0/0)",
    description="Security group allows inbound SSH (TCP port 22) traffic from the entire internet (0.0.0.0/0 or ::/0).",
    resource_type="security_group",
    service="ec2",
    severity="critical",
    risk_category="Network Exposure",
    remediation_instructions="Revoke 0.0.0.0/0 and ::/0 ingress rules on port 22. Restrict SSH to corporate VPN CIDR blocks or adopt AWS Systems Manager Session Manager.",
    references=[
        {"title": "CIS AWS Benchmark 5.2", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
        {"title": "AWS Systems Manager Session Manager", "url": "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html"},
    ],
    compliance_mappings=["CIS-AWS-5.2", "NIST-PR.AC-5", "WAR-SEC05", "ISO-A.13.1.3"],
    remediation_supported=True,
    exploitability=0.95,
    business_impact=0.90,
)
def check_sg_unrestricted_ssh(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    exposed = []
    for perm in _ensure_list(cfg.get("ingress_rules")):
        proto = str(perm.get("protocol", ""))
        fp = perm.get("from_port")
        tp = perm.get("to_port")
        cidrs = _ensure_list(perm.get("cidrs"))
        if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
            if proto == "-1" or (fp is not None and tp is not None and fp <= 22 <= tp):
                exposed.append(perm)
    if exposed:
        return {"exposed_rules": exposed}
    return None


@register_rule(
    id="AWS-EC2-002",
    name="Unrestricted RDP Access (Port 3389 Open to 0.0.0.0/0)",
    description="Security group permits inbound Remote Desktop (TCP port 3389) access from the entire internet.",
    resource_type="security_group",
    service="ec2",
    severity="critical",
    risk_category="Network Exposure",
    remediation_instructions="Revoke unrestricted port 3389 ingress rules and require VPN/bastion access or AWS Systems Manager Fleet Manager.",
    references=[
        {"title": "CIS AWS Benchmark 5.3", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-5.3", "NIST-PR.AC-5", "WAR-SEC05", "ISO-A.13.1.3"],
    remediation_supported=True,
    exploitability=0.95,
    business_impact=0.90,
)
def check_sg_unrestricted_rdp(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    exposed = []
    for perm in _ensure_list(cfg.get("ingress_rules")):
        proto = str(perm.get("protocol", ""))
        fp = perm.get("from_port")
        tp = perm.get("to_port")
        cidrs = _ensure_list(perm.get("cidrs"))
        if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
            if proto == "-1" or (fp is not None and tp is not None and fp <= 3389 <= tp):
                exposed.append(perm)
    if exposed:
        return {"exposed_rules": exposed}
    return None


@register_rule(
    id="AWS-EC2-003",
    name="Sensitive Database/Admin Ports Open to Internet",
    description="Security group exposes high-risk service ports (3306, 5432, 6379, 27017, 9200, 1433) or all traffic to 0.0.0.0/0.",
    resource_type="security_group",
    service="ec2",
    severity="high",
    risk_category="Network Exposure",
    remediation_instructions="Restrict database and administrative ports to private subnet CIDRs or application security group references.",
    references=[
        {"title": "VPC Security Group Best Practices", "url": "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html"},
    ],
    compliance_mappings=["NIST-PR.AC-5", "WAR-SEC05", "ISO-A.13.1.1"],
    remediation_supported=False,
    exploitability=0.85,
    business_impact=0.90,
)
def check_sg_sensitive_ports(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    sensitive_ports = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
    hits = []
    for perm in _ensure_list(cfg.get("ingress_rules")):
        proto = str(perm.get("protocol", ""))
        fp = perm.get("from_port")
        tp = perm.get("to_port")
        cidrs = _ensure_list(perm.get("cidrs"))
        if not any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
            continue
        if proto == "-1":
            hits.append({"service": "ALL_TRAFFIC", "cidrs": cidrs})
            continue
        if fp is None or tp is None:
            continue
        for port, label in sensitive_ports.items():
            if fp <= port <= tp:
                hits.append({"port": port, "service": label, "cidrs": cidrs})
    if hits:
        return {"exposed_services": hits}
    return None


@register_rule(
    id="AWS-EC2-004",
    name="EC2 Instance Publicly Exposed with Public IP",
    description="Running EC2 instance has a public IPv4 address attached directly, expanding the external attack surface.",
    resource_type="ec2_instance",
    service="ec2",
    severity="medium",
    risk_category="Network Exposure",
    remediation_instructions="Place non-edge EC2 instances in private subnets behind an Application Load Balancer (ALB) and remove direct public IP addresses.",
    references=[
        {"title": "EC2 Security Best Practices", "url": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security.html"},
    ],
    compliance_mappings=["NIST-PR.AC-5", "WAR-SEC05", "ISO-A.13.1.3"],
    remediation_supported=False,
    exploitability=0.55,
    business_impact=0.65,
)
def check_ec2_public_ip(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if cfg.get("state") == "running" and cfg.get("public_ip"):
        return {
            "public_ip": cfg.get("public_ip"),
            "subnet_id": cfg.get("subnet_id"),
            "security_groups": cfg.get("security_groups", []),
        }
    return None


@register_rule(
    id="AWS-EC2-005",
    name="EC2 Instance IMDSv2 Not Enforced",
    description="EC2 instance allows IMDSv1 (HttpTokens=optional), increasing exposure to SSRF credential theft.",
    resource_type="ec2_instance",
    service="ec2",
    severity="medium",
    risk_category="Instance Hardening",
    remediation_instructions="Configure MetadataOptions.HttpTokens to 'required' to enforce IMDSv2 session-oriented metadata requests.",
    references=[
        {"title": "Configure IMDSv2", "url": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"},
    ],
    compliance_mappings=["CIS-AWS-5.6", "WAR-SEC06", "ISO-A.12.6.1"],
    remediation_supported=False,
    exploitability=0.60,
    business_impact=0.75,
)
def check_ec2_imdsv2(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if cfg.get("state") == "running" and cfg.get("imds_http_tokens", "optional") != "required":
        return {"imds_http_tokens": cfg.get("imds_http_tokens", "optional")}
    return None


# ============================================================
# CLOUDTRAIL SECURITY RULES
# ============================================================

@register_rule(
    id="AWS-CT-001",
    name="CloudTrail Logging Disabled",
    description="CloudTrail trail exists but active logging is turned off, leaving AWS API activity unrecorded.",
    resource_type="cloudtrail",
    service="cloudtrail",
    severity="critical",
    risk_category="Logging & Monitoring",
    remediation_instructions="Enable logging on the CloudTrail trail immediately and ensure it covers all AWS regions.",
    references=[
        {"title": "CIS AWS Benchmark 3.1", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-3.1", "NIST-DE.CM-1", "WAR-SEC04", "ISO-A.12.4.1"],
    remediation_supported=True,
    exploitability=0.70,
    business_impact=0.95,
)
def check_ct_logging_enabled(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("is_logging", False):
        return {"is_logging": False, "trail_name": cfg.get("trail_name")}
    return None


@register_rule(
    id="AWS-CT-002",
    name="CloudTrail Multi-Region Tracking Disabled",
    description="CloudTrail trail is not configured as a multi-region trail, allowing blind spots in unused or secondary regions.",
    resource_type="cloudtrail",
    service="cloudtrail",
    severity="high",
    risk_category="Logging & Monitoring",
    remediation_instructions="Update the trail to enable IsMultiRegionTrail so API events across all current and future regions are captured.",
    references=[
        {"title": "CIS AWS Benchmark 3.1", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-3.1", "NIST-DE.AE-3", "WAR-SEC04", "ISO-A.12.4.1"],
    remediation_supported=False,
    exploitability=0.55,
    business_impact=0.75,
)
def check_ct_multi_region(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("is_multi_region_trail", False):
        return {"is_multi_region_trail": False}
    return None


@register_rule(
    id="AWS-CT-003",
    name="CloudTrail Log File Validation Disabled",
    description="CloudTrail log file integrity validation is disabled, preventing detection of tampered or deleted audit logs.",
    resource_type="cloudtrail",
    service="cloudtrail",
    severity="medium",
    risk_category="Audit Integrity",
    remediation_instructions="Enable LogFileValidationEnabled on the trail to generate cryptographic SHA-256 digest files.",
    references=[
        {"title": "CIS AWS Benchmark 3.2", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-3.2", "NIST-PR.PT-1", "WAR-SEC04", "ISO-A.12.4.2"],
    remediation_supported=True,
    exploitability=0.40,
    business_impact=0.70,
)
def check_ct_log_validation(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("log_file_validation_enabled", False):
        return {"log_file_validation_enabled": False}
    return None


@register_rule(
    id="AWS-CT-004",
    name="CloudTrail Logs Missing KMS Encryption",
    description="CloudTrail log files are not encrypted using AWS KMS (SSE-KMS) at rest.",
    resource_type="cloudtrail",
    service="cloudtrail",
    severity="medium",
    risk_category="Data Protection",
    remediation_instructions="Associate a customer-managed AWS KMS key with the CloudTrail trail to encrypt log files at rest.",
    references=[
        {"title": "CIS AWS Benchmark 3.7", "url": "https://www.cisecurity.org/benchmark/amazon_web_services"},
    ],
    compliance_mappings=["CIS-AWS-3.7", "NIST-PR.DS-1", "WAR-SEC08", "ISO-A.10.1.1"],
    remediation_supported=False,
    exploitability=0.35,
    business_impact=0.65,
)
def check_ct_kms_encryption(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not cfg.get("kms_key_id"):
        return {"kms_key_id": None, "reason": "No KMS key ARN configured on trail."}
    return None
