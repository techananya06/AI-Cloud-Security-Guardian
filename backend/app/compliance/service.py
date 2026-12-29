"""Compliance framework controls and account evaluation across CIS AWS, NIST CSF, AWS Well-Architected, and ISO 27001."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models import CloudAccount, ComplianceControl, ComplianceResult, SecurityFinding

CONTROLS_SEED: List[Dict[str, Any]] = [
    # CIS AWS Foundations Benchmark
    {"id": "CIS-AWS-1.10", "framework": "CIS AWS", "control_code": "1.10", "title": "Ensure MFA is enabled for all IAM users with console password", "description": "Multi-Factor Authentication adds critical defense against compromised passwords.", "category": "Identity", "mapped_rule_ids": ["AWS-IAM-001"], "is_automated": True, "recommendation": "Enable virtual or hardware MFA for all console IAM users."},
    {"id": "CIS-AWS-1.12", "framework": "CIS AWS", "control_code": "1.12", "title": "Ensure credentials unused for 45/90+ days are disabled", "description": "Stale credentials increase risk of unnoticed compromise.", "category": "Identity", "mapped_rule_ids": ["AWS-IAM-003"], "is_automated": True, "recommendation": "Deactivate and remove unused IAM access keys."},
    {"id": "CIS-AWS-1.15", "framework": "CIS AWS", "control_code": "1.15", "title": "Ensure IAM users receive permissions only through groups/roles", "description": "Direct AdministratorAccess attachments violate least privilege.", "category": "Identity", "mapped_rule_ids": ["AWS-IAM-002"], "is_automated": True, "recommendation": "Move privileges to scoped IAM groups or IAM Identity Center roles."},
    {"id": "CIS-AWS-1.16", "framework": "CIS AWS", "control_code": "1.16", "title": "Ensure IAM policies granting full '*:*' admin privileges are not attached", "description": "Wildcard policies create excessive blast radius.", "category": "Identity", "mapped_rule_ids": ["AWS-IAM-004"], "is_automated": True, "recommendation": "Replace full wildcard policies with least-privilege statements."},
    {"id": "CIS-AWS-2.1.1", "framework": "CIS AWS", "control_code": "2.1.1", "title": "Ensure S3 buckets use encryption at rest", "description": "Encrypting objects protects stored data against unauthorized physical or logical access.", "category": "Storage", "mapped_rule_ids": ["AWS-S3-002"], "is_automated": True, "recommendation": "Enable SSE-S3 or SSE-KMS default encryption on all buckets."},
    {"id": "CIS-AWS-2.1.2", "framework": "CIS AWS", "control_code": "2.1.2", "title": "Ensure S3 bucket policies deny HTTP requests", "description": "Enforce TLS transport for all S3 data transfers.", "category": "Storage", "mapped_rule_ids": ["AWS-S3-004"], "is_automated": True, "recommendation": "Add a Deny statement for aws:SecureTransport=false."},
    {"id": "CIS-AWS-2.1.3", "framework": "CIS AWS", "control_code": "2.1.3", "title": "Ensure S3 bucket versioning is enabled", "description": "Versioning protects against accidental or malicious overwrites.", "category": "Storage", "mapped_rule_ids": ["AWS-S3-003"], "is_automated": True, "recommendation": "Enable versioning on S3 buckets."},
    {"id": "CIS-AWS-2.1.5", "framework": "CIS AWS", "control_code": "2.1.5", "title": "Ensure S3 Block Public Access is enabled", "description": "Prevent unintended public exposure of S3 data.", "category": "Storage", "mapped_rule_ids": ["AWS-S3-001"], "is_automated": True, "recommendation": "Enable all four Block Public Access settings."},
    {"id": "CIS-AWS-3.1", "framework": "CIS AWS", "control_code": "3.1", "title": "Ensure CloudTrail is enabled in all regions", "description": "Record API activity across every AWS region.", "category": "Logging", "mapped_rule_ids": ["AWS-CT-001", "AWS-CT-002"], "is_automated": True, "recommendation": "Enable active multi-region CloudTrail logging."},
    {"id": "CIS-AWS-3.2", "framework": "CIS AWS", "control_code": "3.2", "title": "Ensure CloudTrail log file validation is enabled", "description": "Detect tampering or deletion of audit logs.", "category": "Logging", "mapped_rule_ids": ["AWS-CT-003"], "is_automated": True, "recommendation": "Enable LogFileValidationEnabled on CloudTrail trails."},
    {"id": "CIS-AWS-3.6", "framework": "CIS AWS", "control_code": "3.6", "title": "Ensure S3 server access logging is enabled", "description": "Support forensic tracking of object requests.", "category": "Logging", "mapped_rule_ids": ["AWS-S3-005"], "is_automated": True, "recommendation": "Enable server access logging on S3 buckets."},
    {"id": "CIS-AWS-3.7", "framework": "CIS AWS", "control_code": "3.7", "title": "Ensure CloudTrail logs are encrypted using KMS", "description": "Protect audit trails at rest with customer-managed keys.", "category": "Logging", "mapped_rule_ids": ["AWS-CT-004"], "is_automated": True, "recommendation": "Configure a KMS key on CloudTrail trails."},
    {"id": "CIS-AWS-5.2", "framework": "CIS AWS", "control_code": "5.2", "title": "Ensure no security groups allow SSH ingress from 0.0.0.0/0", "description": "Eliminate brute-force and exploit exposure on TCP port 22.", "category": "Networking", "mapped_rule_ids": ["AWS-EC2-001"], "is_automated": True, "recommendation": "Revoke 0.0.0.0/0 ingress on port 22 and adopt SSM Session Manager."},
    {"id": "CIS-AWS-5.3", "framework": "CIS AWS", "control_code": "5.3", "title": "Ensure no security groups allow RDP ingress from 0.0.0.0/0", "description": "Eliminate exposed Windows remote desktop endpoints.", "category": "Networking", "mapped_rule_ids": ["AWS-EC2-002"], "is_automated": True, "recommendation": "Revoke 0.0.0.0/0 ingress on port 3389."},
    {"id": "CIS-AWS-5.6", "framework": "CIS AWS", "control_code": "5.6", "title": "Ensure EC2 Metadata IMDSv2 is required", "description": "Mitigate SSRF attacks targeting instance credentials.", "category": "Compute", "mapped_rule_ids": ["AWS-EC2-005"], "is_automated": True, "recommendation": "Set HttpTokens=required on EC2 instances."},
    {"id": "CIS-AWS-1.1", "framework": "CIS AWS", "control_code": "1.1", "title": "Maintain current security contact details", "description": "Organization contact metadata requires manual verification outside current read-only API scan scope.", "category": "Governance", "mapped_rule_ids": [], "is_automated": False, "recommendation": "Verify AWS account alternate security contact in AWS Console."},

    # NIST Cybersecurity Framework
    {"id": "NIST-PR.AC-1", "framework": "NIST CSF", "control_code": "PR.AC-1", "title": "Identities and credentials are issued, managed, and revoked", "description": "Ensure unused/stale credentials are removed promptly.", "category": "Protect", "mapped_rule_ids": ["AWS-IAM-003"], "is_automated": True, "recommendation": "Rotate and prune unused IAM access keys."},
    {"id": "NIST-PR.AC-3", "framework": "NIST CSF", "control_code": "PR.AC-3", "title": "Remote and public access is managed", "description": "Prevent unintended public exposure of cloud storage.", "category": "Protect", "mapped_rule_ids": ["AWS-S3-001"], "is_automated": True, "recommendation": "Enforce S3 Block Public Access."},
    {"id": "NIST-PR.AC-4", "framework": "NIST CSF", "control_code": "PR.AC-4", "title": "Access permissions incorporate least privilege", "description": "Limit IAM user and policy permissions to minimum necessary.", "category": "Protect", "mapped_rule_ids": ["AWS-IAM-002", "AWS-IAM-004", "AWS-IAM-005"], "is_automated": True, "recommendation": "Eliminate wildcard and direct AdministratorAccess grants."},
    {"id": "NIST-PR.AC-5", "framework": "NIST CSF", "control_code": "PR.AC-5", "title": "Network integrity is protected via segmentation", "description": "Restrict public ingress to administrative and database ports.", "category": "Protect", "mapped_rule_ids": ["AWS-EC2-001", "AWS-EC2-002", "AWS-EC2-003", "AWS-EC2-004"], "is_automated": True, "recommendation": "Tighten security groups and keep workloads in private subnets."},
    {"id": "NIST-PR.AC-7", "framework": "NIST CSF", "control_code": "PR.AC-7", "title": "Users and devices are authenticated with strong MFA", "description": "Protect privileged accounts with phishing-resistant MFA.", "category": "Protect", "mapped_rule_ids": ["AWS-IAM-001"], "is_automated": True, "recommendation": "Enforce MFA on all console and privileged IAM identities."},
    {"id": "NIST-PR.DS-1", "framework": "NIST CSF", "control_code": "PR.DS-1", "title": "Data-at-rest is protected with encryption", "description": "Encrypt S3 objects and CloudTrail logs at rest.", "category": "Protect", "mapped_rule_ids": ["AWS-S3-002", "AWS-CT-004"], "is_automated": True, "recommendation": "Enable default encryption and KMS keys."},
    {"id": "NIST-PR.DS-2", "framework": "NIST CSF", "control_code": "PR.DS-2", "title": "Data-in-transit is protected with TLS", "description": "Require encrypted transport for storage access.", "category": "Protect", "mapped_rule_ids": ["AWS-S3-004"], "is_automated": True, "recommendation": "Deny insecure HTTP bucket requests."},
    {"id": "NIST-DE.CM-1", "framework": "NIST CSF", "control_code": "DE.CM-1", "title": "Network and API activity is continuously monitored", "description": "Maintain active multi-region audit logging.", "category": "Detect", "mapped_rule_ids": ["AWS-CT-001", "AWS-CT-002"], "is_automated": True, "recommendation": "Ensure CloudTrail is actively logging all regions."},
    {"id": "NIST-RS.RP-1", "framework": "NIST CSF", "control_code": "RS.RP-1", "title": "Incident response plan is tested and maintained", "description": "Procedural control not evaluable via automated AWS API inspection.", "category": "Respond", "mapped_rule_ids": [], "is_automated": False, "recommendation": "Run periodic tabletop incident response exercises."},

    # AWS Well-Architected Security Pillar
    {"id": "WAR-SEC02", "framework": "AWS Well-Architected", "control_code": "SEC02", "title": "Manage identities with strong authentication", "description": "Require MFA for human and privileged identities.", "category": "Identity", "mapped_rule_ids": ["AWS-IAM-001"], "is_automated": True, "recommendation": "Enforce MFA or IAM Identity Center."},
    {"id": "WAR-SEC03", "framework": "AWS Well-Architected", "control_code": "SEC03", "title": "Manage permissions using least privilege", "description": "Restrict IAM actions and resources strictly.", "category": "Permissions", "mapped_rule_ids": ["AWS-IAM-002", "AWS-IAM-004", "AWS-IAM-005"], "is_automated": True, "recommendation": "Scope policies using IAM Access Analyzer."},
    {"id": "WAR-SEC04", "framework": "AWS Well-Architected", "control_code": "SEC04", "title": "Detect and investigate security events", "description": "Ensure CloudTrail and S3 access logs are enabled and protected.", "category": "Detection", "mapped_rule_ids": ["AWS-CT-001", "AWS-CT-002", "AWS-CT-003", "AWS-S3-005"], "is_automated": True, "recommendation": "Enable multi-region CloudTrail with log validation and S3 access logs."},
    {"id": "WAR-SEC05", "framework": "AWS Well-Architected", "control_code": "SEC05", "title": "Protect network resources", "description": "Eliminate unrestricted public ingress to compute and databases.", "category": "Infrastructure", "mapped_rule_ids": ["AWS-EC2-001", "AWS-EC2-002", "AWS-EC2-003", "AWS-EC2-004"], "is_automated": True, "recommendation": "Restrict security group CIDRs and isolate instances in private subnets."},
    {"id": "WAR-SEC06", "framework": "AWS Well-Architected", "control_code": "SEC06", "title": "Protect compute resources", "description": "Harden EC2 instances using IMDSv2.", "category": "Compute", "mapped_rule_ids": ["AWS-EC2-005"], "is_automated": True, "recommendation": "Require IMDSv2 tokens across running EC2 instances."},
    {"id": "WAR-SEC07", "framework": "AWS Well-Architected", "control_code": "SEC07", "title": "Classify and protect exposed data", "description": "Prevent unauthorized public bucket access.", "category": "Data", "mapped_rule_ids": ["AWS-S3-001"], "is_automated": True, "recommendation": "Enable Block Public Access on every S3 bucket."},
    {"id": "WAR-SEC08", "framework": "AWS Well-Architected", "control_code": "SEC08", "title": "Protect data at rest", "description": "Encrypt S3 buckets and audit logs.", "category": "Data", "mapped_rule_ids": ["AWS-S3-002", "AWS-CT-004"], "is_automated": True, "recommendation": "Enable KMS encryption on S3 and CloudTrail."},
    {"id": "WAR-SEC09", "framework": "AWS Well-Architected", "control_code": "SEC09", "title": "Protect data in transit", "description": "Mandate TLS transport on S3 buckets.", "category": "Data", "mapped_rule_ids": ["AWS-S3-004"], "is_automated": True, "recommendation": "Enforce SecureTransport policies."},

    # ISO 27001
    {"id": "ISO-A.9.2.3", "framework": "ISO 27001", "control_code": "A.9.2.3", "title": "Management of privileged access rights", "description": "Restrict and control administrative IAM privileges.", "category": "Access Control", "mapped_rule_ids": ["AWS-IAM-002", "AWS-IAM-004"], "is_automated": True, "recommendation": "Remove standing AdministratorAccess and full wildcard policies."},
    {"id": "ISO-A.9.4.1", "framework": "ISO 27001", "control_code": "A.9.4.1", "title": "Information access restriction", "description": "Prevent unrestricted public access to cloud storage and wildcard policies.", "category": "Access Control", "mapped_rule_ids": ["AWS-S3-001", "AWS-IAM-005"], "is_automated": True, "recommendation": "Restrict S3 exposure and scope IAM actions."},
    {"id": "ISO-A.9.4.2", "framework": "ISO 27001", "control_code": "A.9.4.2", "title": "Secure log-on procedures", "description": "Enforce MFA for privileged user authentication.", "category": "Access Control", "mapped_rule_ids": ["AWS-IAM-001"], "is_automated": True, "recommendation": "Enable MFA across console accounts."},
    {"id": "ISO-A.10.1.1", "framework": "ISO 27001", "control_code": "A.10.1.1", "title": "Cryptographic controls policy", "description": "Encrypt data stored in S3 and CloudTrail.", "category": "Cryptography", "mapped_rule_ids": ["AWS-S3-002", "AWS-CT-004"], "is_automated": True, "recommendation": "Use AWS KMS or AES-256 encryption."},
    {"id": "ISO-A.12.4.1", "framework": "ISO 27001", "control_code": "A.12.4.1", "title": "Event logging", "description": "Maintain comprehensive CloudTrail and S3 access logging.", "category": "Operations", "mapped_rule_ids": ["AWS-CT-001", "AWS-CT-002", "AWS-S3-005"], "is_automated": True, "recommendation": "Enable continuous multi-region CloudTrail and access logging."},
    {"id": "ISO-A.12.4.2", "framework": "ISO 27001", "control_code": "A.12.4.2", "title": "Protection of log information", "description": "Verify integrity of audit logs.", "category": "Operations", "mapped_rule_ids": ["AWS-CT-003"], "is_automated": True, "recommendation": "Enable CloudTrail log file validation."},
    {"id": "ISO-A.13.1.3", "framework": "ISO 27001", "control_code": "A.13.1.3", "title": "Segregation in networks", "description": "Restrict internet-facing administrative ports and instances.", "category": "Communications", "mapped_rule_ids": ["AWS-EC2-001", "AWS-EC2-002", "AWS-EC2-004"], "is_automated": True, "recommendation": "Enforce private subnets and restrict SG CIDRs."},
    {"id": "ISO-A.18.1.1", "framework": "ISO 27001", "control_code": "A.18.1.1", "title": "Identification of applicable legislation", "description": "Legal and regulatory inventory requires manual organizational review.", "category": "Compliance", "mapped_rule_ids": [], "is_automated": False, "recommendation": "Document legal requirements in your ISMS register."},
]


def sync_compliance_controls(db: Session) -> None:
    for item in CONTROLS_SEED:
        existing = db.get(ComplianceControl, item["id"])
        if existing:
            for k, v in item.items():
                setattr(existing, k, v)
        else:
            db.add(ComplianceControl(**item))
    db.commit()


def evaluate_account_compliance(db: Session, account: CloudAccount) -> None:
    sync_compliance_controls(db)
    controls = db.query(ComplianceControl).all()
    open_findings = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.account_id == account.id,
            SecurityFinding.status.in_(["open", "in_progress"]),
        )
        .all()
    )
    findings_by_rule: Dict[str, List[SecurityFinding]] = {}
    for f in open_findings:
        findings_by_rule.setdefault(f.rule_id, []).append(f)

    now = datetime.now(timezone.utc)
    has_scanned = account.last_scanned_at is not None

    for ctrl in controls:
        if not ctrl.is_automated or not ctrl.mapped_rule_ids or not has_scanned:
            status = "not_evaluated"
            fail_count = 0
            affected: List[str] = []
        else:
            matched: List[SecurityFinding] = []
            for rid in ctrl.mapped_rule_ids:
                matched.extend(findings_by_rule.get(rid, []))
            status = "fail" if matched else "pass"
            fail_count = len(matched)
            affected = sorted({m.resource_db_id for m in matched})

        existing = (
            db.query(ComplianceResult)
            .filter(ComplianceResult.account_id == account.id, ComplianceResult.control_id == ctrl.id)
            .first()
        )
        if existing:
            existing.status = status
            existing.failed_findings_count = fail_count
            existing.affected_resource_ids = affected
            existing.evaluated_at = now
        else:
            db.add(
                ComplianceResult(
                    organization_id=account.organization_id,
                    account_id=account.id,
                    control_id=ctrl.id,
                    status=status,
                    failed_findings_count=fail_count,
                    affected_resource_ids=affected,
                    evaluated_at=now,
                )
            )
    db.commit()


def get_compliance_summary(db: Session, organization_id: str, account_id: Optional[str] = None) -> Dict[str, Any]:
    sync_compliance_controls(db)
    controls = db.query(ComplianceControl).all()
    rq = db.query(ComplianceResult).filter(ComplianceResult.organization_id == organization_id)
    if account_id:
        rq = rq.filter(ComplianceResult.account_id == account_id)
    results = rq.all()

    by_control: Dict[str, List[ComplianceResult]] = {}
    for r in results:
        by_control.setdefault(r.control_id, []).append(r)

    frameworks: Dict[str, Dict[str, Any]] = {}
    for ctrl in controls:
        fw = frameworks.setdefault(
            ctrl.framework,
            {"framework": ctrl.framework, "passing": 0, "failing": 0, "not_evaluated": 0, "total": 0},
        )
        fw["total"] += 1
        res_list = by_control.get(ctrl.id, [])
        if not res_list or not ctrl.is_automated:
            fw["not_evaluated"] += 1
        elif any(r.status == "fail" for r in res_list):
            fw["failing"] += 1
        elif any(r.status == "pass" for r in res_list):
            fw["passing"] += 1
        else:
            fw["not_evaluated"] += 1

    output = []
    for fw in frameworks.values():
        evaluated = fw["passing"] + fw["failing"]
        fw["evaluated"] = evaluated
        fw["compliance_percentage"] = round((fw["passing"] / evaluated) * 100.0, 1) if evaluated > 0 else 0.0
        output.append(fw)

    total_pass = sum(f["passing"] for f in output)
    total_fail = sum(f["failing"] for f in output)
    total_ne = sum(f["not_evaluated"] for f in output)
    total_eval = total_pass + total_fail

    return {
        "disclaimer": "Control mappings are informational internal evaluations based on automated rules. They do NOT represent official compliance certification.",
        "overall_compliance_percentage": round((total_pass / total_eval) * 100.0, 1) if total_eval > 0 else 0.0,
        "total_passing": total_pass,
        "total_failing": total_fail,
        "total_not_evaluated": total_ne,
        "frameworks": output,
    }
