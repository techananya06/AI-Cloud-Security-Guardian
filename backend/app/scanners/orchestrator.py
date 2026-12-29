"""Unified scan orchestrator supporting live Boto3 scans and simulated Demo scans."""
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.security import decrypt_secret
from app.models import (
    CloudAccount,
    CloudRegion,
    CloudResource,
    ScanJob,
    ScanResult,
    SecurityFinding,
)
from app.scanners.aws_scanner import scan_cloudtrail, scan_ec2, scan_iam, scan_s3
from app.scanners.aws_session import assume_readonly_session
from app.scanners.demo_simulator import get_demo_resources
from app.security_rules import evaluate_resource, sync_rules_to_db
from app.services.audit import create_notification, log_audit
from app.services.risk_engine import compute_finding_risk_score, compute_posture_score

logger = logging.getLogger(__name__)

ALL_SERVICES = ["s3", "iam", "ec2", "cloudtrail"]


def _upsert_resource(
    db: Session,
    account: CloudAccount,
    raw: Dict[str, Any],
    now: datetime,
) -> CloudResource:
    existing = (
        db.query(CloudResource)
        .filter(
            CloudResource.account_id == account.id,
            CloudResource.resource_arn == raw["resource_arn"],
        )
        .first()
    )
    if existing:
        existing.resource_name = raw["resource_name"]
        existing.exposure = raw.get("exposure", "private")
        existing.criticality = raw.get("criticality", "medium")
        existing.tags = raw.get("tags", {})
        existing.configuration = raw.get("configuration", {})
        existing.region = raw["region"]
        existing.last_seen_at = now
        return existing

    res = CloudResource(
        organization_id=account.organization_id,
        account_id=account.id,
        resource_id=raw["resource_id"],
        resource_arn=raw["resource_arn"],
        resource_name=raw["resource_name"],
        resource_type=raw["resource_type"],
        service=raw["service"],
        region=raw["region"],
        exposure=raw.get("exposure", "private"),
        criticality=raw.get("criticality", "medium"),
        tags=raw.get("tags", {}),
        configuration=raw.get("configuration", {}),
        is_demo=account.is_demo,
        last_seen_at=now,
    )
    db.add(res)
    db.flush()
    return res


def run_account_scan(
    db: Session,
    scan_job_id: str,
    regions: Optional[List[str]] = None,
    services: Optional[List[str]] = None,
) -> ScanJob:
    """Execute a scan job synchronously (invoked either directly or by Celery worker)."""
    sync_rules_to_db(db)

    job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
    if not job:
        raise ValueError(f"ScanJob {scan_job_id} not found")

    account = db.query(CloudAccount).filter(CloudAccount.id == job.account_id).first()
    if not account:
        job.status = "failed"
        job.error_message = "Associated cloud account no longer exists."
        db.commit()
        return job

    now = datetime.now(timezone.utc)
    job.status = "running"
    job.started_at = now
    db.commit()

    enabled_regions = regions or [r.region_name for r in account.regions if r.is_enabled] or [account.default_region]
    target_services = [s.lower() for s in (services or ALL_SERVICES) if s.lower() in ALL_SERVICES]
    job.regions_scanned = enabled_regions
    job.services_scanned = target_services

    collected_resources: List[Dict[str, Any]] = []
    had_errors = False

    try:
        if account.is_demo:
            t0 = time.monotonic()
            demo_data = get_demo_resources(account.aws_account_id)
            filtered = [
                r for r in demo_data
                if r["service"] in target_services and (r["region"] == "global" or r["region"] in enabled_regions)
            ]
            # Keep track of existing remediated resource configs so re-scans verify fixes!
            existing_by_arn = {
                cr.resource_arn: cr
                for cr in db.query(CloudResource).filter(CloudResource.account_id == account.id).all()
            }
            for item in filtered:
                if item["resource_arn"] in existing_by_arn and existing_by_arn[item["resource_arn"]].tags.get("_remediated"):
                    merged_cfg = dict(item["configuration"])
                    merged_cfg.update(existing_by_arn[item["resource_arn"]].configuration)
                    item = dict(item)
                    item["configuration"] = merged_cfg
                    item["exposure"] = existing_by_arn[item["resource_arn"]].exposure
                collected_resources.append(item)

            for svc in target_services:
                svc_res = [r for r in collected_resources if r["service"] == svc]
                db.add(
                    ScanResult(
                        scan_job_id=job.id,
                        service=svc,
                        region="multi-region" if svc in ("ec2", "cloudtrail") else "global",
                        status="success",
                        resources_found=len(svc_res),
                        findings_found=0,
                        duration_ms=max(12, int((time.monotonic() - t0) * 1000) // max(1, len(target_services))),
                    )
                )
        else:
            if not account.role_arn or not account.external_id_encrypted:
                raise ValueError("Live AWS account is missing IAM Role ARN or encrypted ExternalId.")
            ext_id = decrypt_secret(account.external_id_encrypted)
            session = assume_readonly_session(account.role_arn, ext_id, account.default_region)

            # Global services
            if "s3" in target_services:
                res, dur, err = scan_s3(session, account.aws_account_id, account.default_region)
                collected_resources.extend(res)
                if err:
                    had_errors = True
                db.add(ScanResult(
                    scan_job_id=job.id, service="s3", region="global",
                    status="partial" if (err and res) else ("error" if err else "success"),
                    resources_found=len(res), findings_found=0, duration_ms=dur, error_detail=err,
                ))

            if "iam" in target_services:
                res, dur, err = scan_iam(session, account.aws_account_id, account.default_region)
                collected_resources.extend(res)
                if err:
                    had_errors = True
                db.add(ScanResult(
                    scan_job_id=job.id, service="iam", region="global",
                    status="partial" if (err and res) else ("error" if err else "success"),
                    resources_found=len(res), findings_found=0, duration_ms=dur, error_detail=err,
                ))

            # Regional services
            for reg in enabled_regions:
                if "ec2" in target_services:
                    res, dur, err = scan_ec2(session, account.aws_account_id, reg)
                    collected_resources.extend(res)
                    if err:
                        had_errors = True
                    db.add(ScanResult(
                        scan_job_id=job.id, service="ec2", region=reg,
                        status="partial" if (err and res) else ("error" if err else "success"),
                        resources_found=len(res), findings_found=0, duration_ms=dur, error_detail=err,
                    ))
                if "cloudtrail" in target_services:
                    res, dur, err = scan_cloudtrail(session, account.aws_account_id, reg)
                    collected_resources.extend(res)
                    if err:
                        had_errors = True
                    db.add(ScanResult(
                        scan_job_id=job.id, service="cloudtrail", region=reg,
                        status="partial" if (err and res) else ("error" if err else "success"),
                        resources_found=len(res), findings_found=0, duration_ms=dur, error_detail=err,
                    ))

        # Persist resources and evaluate deterministic rules
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        svc_findings_map: Dict[str, int] = {s: 0 for s in target_services}
        active_finding_keys: set[tuple[str, str]] = set()
        persisted_resources: List[CloudResource] = []

        for raw in collected_resources:
            cr = _upsert_resource(db, account, raw, now)
            persisted_resources.append(cr)
            triggered = evaluate_resource(cr.resource_type, cr.configuration)
            for item in triggered:
                rule = item["rule"]
                evidence = item["evidence"]
                key = (cr.id, rule.id)
                active_finding_keys.add(key)

                rscore = compute_finding_risk_score(
                    severity=rule.severity,
                    exposure=cr.exposure,
                    criticality=cr.criticality,
                    exploitability=rule.exploitability,
                    business_impact=rule.business_impact,
                )

                existing_f = (
                    db.query(SecurityFinding)
                    .filter(
                        SecurityFinding.account_id == account.id,
                        SecurityFinding.resource_db_id == cr.id,
                        SecurityFinding.rule_id == rule.id,
                    )
                    .order_by(SecurityFinding.created_at.desc())
                    .first()
                )
                if existing_f:
                    existing_f.scan_job_id = job.id
                    existing_f.evidence = evidence
                    existing_f.risk_score = rscore
                    existing_f.last_detected_at = now
                    if existing_f.status == "resolved":
                        existing_f.status = "open"
                        existing_f.resolved_at = None
                    if existing_f.status in ("open", "in_progress"):
                        sev_counts[rule.severity] = sev_counts.get(rule.severity, 0) + 1
                else:
                    db.add(
                        SecurityFinding(
                            organization_id=account.organization_id,
                            account_id=account.id,
                            resource_db_id=cr.id,
                            scan_job_id=job.id,
                            rule_id=rule.id,
                            title=f"{rule.name}: {cr.resource_name}",
                            description=rule.description,
                            severity=rule.severity,
                            risk_category=rule.risk_category,
                            risk_score=rscore,
                            status="open",
                            region=cr.region,
                            service=cr.service,
                            resource_type=cr.resource_type,
                            evidence=evidence,
                            remediation_summary=rule.remediation_instructions,
                            is_demo=account.is_demo,
                            first_detected_at=now,
                            last_detected_at=now,
                        )
                    )
                    sev_counts[rule.severity] = sev_counts.get(rule.severity, 0) + 1
                svc_findings_map[cr.service] = svc_findings_map.get(cr.service, 0) + 1

        # Auto-resolve previously open findings on scanned resources that no longer fail
        scanned_res_ids = {cr.id for cr in persisted_resources}
        if scanned_res_ids:
            open_prev = (
                db.query(SecurityFinding)
                .filter(
                    SecurityFinding.account_id == account.id,
                    SecurityFinding.resource_db_id.in_(scanned_res_ids),
                    SecurityFinding.status.in_(["open", "in_progress"]),
                )
                .all()
            )
            for pf in open_prev:
                if (pf.resource_db_id, pf.rule_id) not in active_finding_keys:
                    pf.status = "resolved"
                    pf.resolved_at = now

        # Update findings_found on scan_results
        for sr in db.query(ScanResult).filter(ScanResult.scan_job_id == job.id).all():
            sr.findings_found = svc_findings_map.get(sr.service, 0)

        # Compute overall score across ALL open findings on account
        db.flush()
        all_open = (
            db.query(SecurityFinding)
            .filter(
                SecurityFinding.account_id == account.id,
                SecurityFinding.status.in_(["open", "in_progress"]),
            )
            .all()
        )
        total_res_count = db.query(CloudResource).filter(CloudResource.account_id == account.id).count()
        score = compute_posture_score(
            [{"severity": f.severity, "status": f.status} for f in all_open],
            total_res_count,
        )

        job.status = "completed_with_errors" if had_errors else "completed"
        job.resources_scanned = len(persisted_resources)
        job.findings_total = sum(sev_counts.values())
        job.critical_count = sev_counts["critical"]
        job.high_count = sev_counts["high"]
        job.medium_count = sev_counts["medium"]
        job.low_count = sev_counts["low"]
        job.info_count = sev_counts["informational"]
        job.security_score = score
        job.completed_at = datetime.now(timezone.utc)

        account.last_scanned_at = job.completed_at
        account.status = "connected"
        account.status_message = "Scan completed with partial API warnings." if had_errors else "Healthy — read-only scan completed."
        for reg in db.query(CloudRegion).filter(CloudRegion.account_id == account.id).all():
            if reg.region_name in enabled_regions:
                reg.last_scan_status = job.status
                reg.last_scanned_at = job.completed_at

        # Evaluate compliance controls after scan
        from app.compliance.service import evaluate_account_compliance
        evaluate_account_compliance(db, account)

        create_notification(
            db,
            organization_id=account.organization_id,
            severity="critical" if sev_counts["critical"] > 0 else "success",
            title=f"Scan completed for {account.name}",
            message=f"Scanned {len(persisted_resources)} resources ({sev_counts['critical']} critical, {sev_counts['high']} high). Posture score: {score}/100{' [DEMO DATA]' if account.is_demo else ''}.",
            link=f"/scans",
        )
        log_audit(
            db,
            organization_id=account.organization_id,
            user_id=job.triggered_by_user_id,
            action="scan.completed",
            resource_type="scan_job",
            resource_id=job.id,
            details={
                "account_id": account.id,
                "is_demo": account.is_demo,
                "resources_scanned": job.resources_scanned,
                "findings_total": job.findings_total,
                "score": score,
            },
        )
        db.commit()
    except Exception as exc:
        logger.exception("Scan job %s failed", job.id)
        db.rollback()
        job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
        if job:
            job.status = "failed"
            job.error_message = str(exc)
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
    return job
