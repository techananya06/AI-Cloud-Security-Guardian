"""Opt-in, allow-listed remediation planner, dry-run generator, approval, and guarded execution."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import decrypt_secret
from app.models import CloudAccount, CloudResource, RemediationAction, SecurityFinding
from app.scanners.aws_session import assume_readonly_session
from app.security_rules import evaluate_resource
from app.services.audit import create_notification, log_audit

SUPPORTED_REMEDIATION_RULES: Dict[str, str] = {
    "AWS-S3-001": "s3_block_public_access",
    "AWS-S3-002": "s3_enable_encryption",
    "AWS-S3-003": "s3_enable_versioning",
    "AWS-EC2-001": "sg_revoke_public_ssh",
    "AWS-EC2-002": "sg_revoke_public_rdp",
    "AWS-CT-001": "cloudtrail_start_logging",
    "AWS-CT-003": "cloudtrail_enable_validation",
}


def build_dry_run_plan(finding: SecurityFinding, resource: CloudResource) -> Tuple[str, str, Dict[str, Any], Dict[str, Any], List[str]]:
    """Produce a safe dry-run diff, expected impact, and preconditions without mutating cloud state."""
    action_type = SUPPORTED_REMEDIATION_RULES.get(finding.rule_id)
    if not action_type:
        raise ValueError(f"Automated remediation is not supported for rule {finding.rule_id}. Use manual guidance.")

    cfg = dict(resource.configuration or {})
    if action_type == "s3_block_public_access":
        before = {"public_access_block": cfg.get("public_access_block", {}), "policy_is_public": cfg.get("policy_is_public", False)}
        after = {
            "public_access_block": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "public_acl_grants": [],
            "policy_is_public": False,
        }
        impact = "Blocks all public ACLs and bucket policies immediately. Applications relying on unauthenticated public reads will receive HTTP 403."
        preconditions = ["Confirm bucket does not host intentional public static website assets.", "Verify CloudFront OAC/OAI is used if serving public content."]
    elif action_type == "s3_enable_encryption":
        before = {"encryption_enabled": cfg.get("encryption_enabled", False), "sse_algorithm": cfg.get("sse_algorithm")}
        after = {"encryption_enabled": True, "sse_algorithm": "AES256"}
        impact = "Enables default SSE-S3 (AES-256) encryption for all newly written objects. Zero downtime for existing reads."
        preconditions = ["Verify no downstream client enforces plaintext uploads."]
    elif action_type == "s3_enable_versioning":
        before = {"versioning_status": cfg.get("versioning_status", "Disabled")}
        after = {"versioning_status": "Enabled"}
        impact = "Retains previous object versions on overwrite/delete. May increase S3 storage cost; pair with lifecycle expiration rules."
        preconditions = ["Review lifecycle policy for noncurrent version expiration."]
    elif action_type == "sg_revoke_public_ssh":
        before = {"ingress_rules": cfg.get("ingress_rules", [])}
        filtered = [
            r for r in cfg.get("ingress_rules", [])
            if not (any(c in ("0.0.0.0/0", "::/0") for c in r.get("cidrs", [])) and (r.get("from_port") is not None and r.get("from_port") <= 22 <= (r.get("to_port") or 22)))
        ]
        after = {"ingress_rules": filtered}
        impact = "Immediately revokes internet-wide TCP/22 ingress. Active direct SSH sessions from outside VPN may drop."
        preconditions = ["Confirm AWS SSM Session Manager or VPN CIDR rule is already configured for administrative access."]
    elif action_type == "sg_revoke_public_rdp":
        before = {"ingress_rules": cfg.get("ingress_rules", [])}
        filtered = [
            r for r in cfg.get("ingress_rules", [])
            if not (any(c in ("0.0.0.0/0", "::/0") for c in r.get("cidrs", [])) and (r.get("from_port") is not None and r.get("from_port") <= 3389 <= (r.get("to_port") or 3389)))
        ]
        after = {"ingress_rules": filtered}
        impact = "Immediately revokes internet-wide TCP/3389 ingress. Direct public RDP connections will be blocked."
        preconditions = ["Confirm bastion/VPN access or Fleet Manager is available."]
    elif action_type == "cloudtrail_start_logging":
        before = {"is_logging": cfg.get("is_logging", False)}
        after = {"is_logging": True}
        impact = "Resumes CloudTrail API event recording to the configured destination bucket. Minor S3/CloudTrail logging charges apply."
        preconditions = ["Verify target S3 bucket policy allows CloudTrail PutObject."]
    elif action_type == "cloudtrail_enable_validation":
        before = {"log_file_validation_enabled": cfg.get("log_file_validation_enabled", False)}
        after = {"log_file_validation_enabled": True}
        impact = "Generates cryptographic SHA-256 digest files every hour for tamper detection. No service disruption."
        preconditions = ["Confirm destination bucket has sufficient storage quota."]
    else:
        raise ValueError(f"Unsupported action type: {action_type}")

    return action_type, impact, before, after, preconditions


def execute_remediation(db: Session, action: RemediationAction, executor_user_id: str, actor_email: str) -> RemediationAction:
    """Execute an approved allow-listed remediation action and verify resolution."""
    if action.status != "approved":
        raise ValueError("Remediation action must be explicitly approved by an Admin before execution.")

    finding = db.get(SecurityFinding, action.finding_id)
    resource = db.get(CloudResource, finding.resource_db_id) if finding else None
    account = db.get(CloudAccount, action.account_id)
    if not finding or not resource or not account:
        raise ValueError("Associated finding, resource, or cloud account not found.")

    now = datetime.now(timezone.utc)

    if account.is_demo:
        # Update simulated resource config safely so verification & future demo scans confirm the fix
        new_cfg = dict(resource.configuration or {})
        new_cfg.update(action.after_config)
        resource.configuration = new_cfg
        tags = dict(resource.tags or {})
        tags["_remediated"] = "true"
        resource.tags = tags
        if action.action_type == "s3_block_public_access":
            resource.exposure = "private"
        elif action.action_type in ("sg_revoke_public_ssh", "sg_revoke_public_rdp"):
            still_public = any(
                any(c in ("0.0.0.0/0", "::/0") for c in r.get("cidrs", []))
                for r in new_cfg.get("ingress_rules", [])
            )
            if not still_public:
                resource.exposure = "internal"
        exec_log = f"[DEMO DATA] Applied '{action.action_type}' to simulated resource '{resource.resource_name}' at {now.isoformat()}."
    else:
        if not settings.ENABLE_LIVE_REMEDIATION:
            raise PermissionError(
                "Live AWS remediation is disabled by server configuration (ENABLE_LIVE_REMEDIATION=false). "
                "Deploy infrastructure/aws/remediation-opt-in-policy.json and enable the flag explicitly."
            )
        if not account.role_arn or not account.external_id_encrypted:
            raise ValueError("Cloud account missing role configuration for remediation.")
        ext_id = decrypt_secret(account.external_id_encrypted)
        session = assume_readonly_session(account.role_arn, ext_id, resource.region if resource.region != "global" else account.default_region, "AICloudSecurityGuardianRemediation")
        exec_log = _execute_live_aws(session, action.action_type, resource, action.before_config)
        new_cfg = dict(resource.configuration or {})
        new_cfg.update(action.after_config)
        resource.configuration = new_cfg

    # Verify issue resolution deterministically
    post_findings = evaluate_resource(resource.resource_type, resource.configuration)
    still_failing = any(item["rule"].id == finding.rule_id for item in post_findings)
    action.verified_resolved = not still_failing
    action.status = "executed" if action.verified_resolved else "failed"
    action.execution_log = exec_log + (" Verification PASSED: rule no longer triggers." if action.verified_resolved else " Verification FAILED: rule still triggers.")
    action.executed_by_user_id = executor_user_id
    action.executed_at = now

    if action.verified_resolved:
        finding.status = "resolved"
        finding.resolved_at = now

    # Re-evaluate compliance after remediation
    from app.compliance.service import evaluate_account_compliance
    evaluate_account_compliance(db, account)

    create_notification(
        db,
        organization_id=action.organization_id,
        severity="success" if action.verified_resolved else "warning",
        title=f"Remediation {'verified' if action.verified_resolved else 'needs review'}: {resource.resource_name}",
        message=f"Action '{action.action_type}' executed{' [DEMO DATA]' if action.is_demo else ''}.",
        link="/remediation",
    )
    log_audit(
        db,
        organization_id=action.organization_id,
        user_id=executor_user_id,
        actor_email=actor_email,
        action="remediation.executed",
        resource_type="remediation_action",
        resource_id=action.id,
        details={"action_type": action.action_type, "finding_id": finding.id, "verified": action.verified_resolved, "is_demo": action.is_demo},
    )
    db.commit()
    return action


def _execute_live_aws(session: Any, action_type: str, resource: CloudResource, before_cfg: Dict[str, Any]) -> str:
    if action_type == "s3_block_public_access":
        session.client("s3").put_public_access_block(
            Bucket=resource.resource_id,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return f"Executed s3:PutBucketPublicAccessBlock on {resource.resource_id}."
    if action_type == "s3_enable_encryption":
        session.client("s3").put_bucket_encryption(
            Bucket=resource.resource_id,
            ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
        )
        return f"Executed s3:PutEncryptionConfiguration on {resource.resource_id}."
    if action_type == "s3_enable_versioning":
        session.client("s3").put_bucket_versioning(
            Bucket=resource.resource_id,
            VersioningConfiguration={"Status": "Enabled"},
        )
        return f"Executed s3:PutBucketVersioning on {resource.resource_id}."
    if action_type in ("sg_revoke_public_ssh", "sg_revoke_public_rdp"):
        target_port = 22 if action_type == "sg_revoke_public_ssh" else 3389
        ec2 = session.client("ec2", region_name=resource.region)
        for rule in before_cfg.get("ingress_rules", []):
            fp, tp = rule.get("from_port"), rule.get("to_port")
            if fp is not None and tp is not None and fp <= target_port <= tp:
                for cidr in rule.get("cidrs", []):
                    if cidr == "0.0.0.0/0":
                        ec2.revoke_security_group_ingress(
                            GroupId=resource.resource_id,
                            IpPermissions=[{"IpProtocol": rule.get("protocol", "tcp"), "FromPort": fp, "ToPort": tp, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                        )
        return f"Revoked 0.0.0.0/0 port {target_port} ingress on {resource.resource_id}."
    if action_type == "cloudtrail_start_logging":
        session.client("cloudtrail", region_name=resource.region).start_logging(Name=resource.resource_arn)
        return f"Executed cloudtrail:StartLogging on {resource.resource_name}."
    if action_type == "cloudtrail_enable_validation":
        session.client("cloudtrail", region_name=resource.region).update_trail(
            Name=resource.resource_arn, EnableLogFileValidation=True
        )
        return f"Executed cloudtrail:UpdateTrail(EnableLogFileValidation=True) on {resource.resource_name}."
    raise ValueError(f"Unsupported live action: {action_type}")
