"""Compliance, Remediation, Reports, Notifications, and Audit Logs endpoints."""
import os
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.compliance.service import get_compliance_summary, sync_compliance_controls
from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import (
    AuditLog,
    CloudAccount,
    CloudResource,
    ComplianceControl,
    ComplianceResult,
    GeneratedReport,
    Notification,
    RemediationAction,
    SecurityFinding,
    User,
)
from app.remediation.service import build_dry_run_plan, execute_remediation
from app.reports.generator import generate_security_report
from app.schemas.schemas import (
    RemediationActionOut,
    RemediationApproveRequest,
    RemediationDryRunRequest,
    RemediationExecuteRequest,
    ReportGenerateRequest,
    ReportOut,
)
from app.services.audit import log_audit

router = APIRouter(tags=["Compliance, Remediation & Reports"])


# ==================== COMPLIANCE ====================

@router.get("/compliance/summary")
def compliance_summary(
    account_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_compliance_summary(db, current_user.organization_id, account_id)


@router.get("/compliance")
def list_compliance_controls(
    framework: Optional[str] = None,
    account_id: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sync_compliance_controls(db)
    cq = db.query(ComplianceControl)
    if framework:
        cq = cq.filter(ComplianceControl.framework == framework)
    controls = cq.order_by(ComplianceControl.framework.asc(), ComplianceControl.control_code.asc()).all()

    rq = db.query(ComplianceResult).filter(ComplianceResult.organization_id == current_user.organization_id)
    if account_id:
        rq = rq.filter(ComplianceResult.account_id == account_id)
    results = rq.all()
    by_ctrl: dict[str, list[ComplianceResult]] = {}
    for r in results:
        by_ctrl.setdefault(r.control_id, []).append(r)

    items = []
    for ctrl in controls:
        res_list = by_ctrl.get(ctrl.id, [])
        if not ctrl.is_automated or not res_list:
            eval_status = "not_evaluated"
            fail_count = 0
            affected_count = 0
        elif any(r.status == "fail" for r in res_list):
            eval_status = "fail"
            fail_count = sum(r.failed_findings_count for r in res_list)
            affected_count = len({rid for r in res_list for rid in (r.affected_resource_ids or [])})
        elif any(r.status == "pass" for r in res_list):
            eval_status = "pass"
            fail_count = 0
            affected_count = 0
        else:
            eval_status = "not_evaluated"
            fail_count = 0
            affected_count = 0

        if status_filter and eval_status != status_filter:
            continue

        items.append({
            "id": ctrl.id,
            "framework": ctrl.framework,
            "control_code": ctrl.control_code,
            "title": ctrl.title,
            "description": ctrl.description,
            "category": ctrl.category,
            "is_automated": ctrl.is_automated,
            "mapped_rule_ids": ctrl.mapped_rule_ids,
            "recommendation": ctrl.recommendation,
            "status": eval_status,
            "failed_findings_count": fail_count,
            "affected_resources_count": affected_count,
        })

    return {
        "items": items,
        "summary": get_compliance_summary(db, current_user.organization_id, account_id),
    }


# ==================== REMEDIATION ====================

def _serialize_remediation(action: RemediationAction, db: Session) -> RemediationActionOut:
    f = db.get(SecurityFinding, action.finding_id)
    res = db.get(CloudResource, f.resource_db_id) if f else None
    return RemediationActionOut(
        id=action.id,
        finding_id=action.finding_id,
        finding_title=f.title if f else None,
        resource_name=res.resource_name if res else None,
        account_id=action.account_id,
        action_type=action.action_type,
        status=action.status,
        expected_impact=action.expected_impact,
        before_config=action.before_config or {},
        after_config=action.after_config or {},
        preconditions=action.preconditions or [],
        approval_note=action.approval_note,
        execution_log=action.execution_log,
        verified_resolved=action.verified_resolved,
        is_demo=action.is_demo,
        approved_at=action.approved_at,
        executed_at=action.executed_at,
        created_at=action.created_at,
    )


@router.get("/remediation")
def list_remediations(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from app.remediation.service import SUPPORTED_REMEDIATION_RULES
    actions = (
        db.query(RemediationAction)
        .filter(RemediationAction.organization_id == current_user.organization_id)
        .order_by(RemediationAction.created_at.desc())
        .all()
    )
    eligible_findings = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.organization_id == current_user.organization_id,
            SecurityFinding.status.in_(["open", "in_progress"]),
            SecurityFinding.rule_id.in_(list(SUPPORTED_REMEDIATION_RULES.keys())),
        )
        .order_by(SecurityFinding.risk_score.desc())
        .all()
    )
    return {
        "actions": [_serialize_remediation(a, db) for a in actions],
        "eligible_findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "region": f.region,
                "action_type": SUPPORTED_REMEDIATION_RULES[f.rule_id],
                "is_demo": f.is_demo,
            }
            for f in eligible_findings
        ],
    }


@router.post("/remediation/dry-run", response_model=RemediationActionOut, status_code=status.HTTP_201_CREATED)
def create_remediation_dry_run(
    payload: RemediationDryRunRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    finding = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.id == payload.finding_id, SecurityFinding.organization_id == current_user.organization_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    resource = db.get(CloudResource, finding.resource_db_id)
    if not resource:
        raise HTTPException(status_code=404, detail="Associated cloud resource not found.")

    try:
        action_type, impact, before_cfg, after_cfg, preconditions = build_dry_run_plan(finding, resource)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    action = RemediationAction(
        organization_id=current_user.organization_id,
        finding_id=finding.id,
        account_id=finding.account_id,
        action_type=action_type,
        status="dry_run",
        expected_impact=impact,
        before_config=before_cfg,
        after_config=after_cfg,
        preconditions=preconditions,
        requested_by_user_id=current_user.id,
        is_demo=finding.is_demo,
    )
    db.add(action)
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="remediation.dry_run_created",
        resource_type="remediation_action",
        resource_id=action.id,
        details={"finding_id": finding.id, "action_type": action_type, "is_demo": finding.is_demo},
    )
    db.commit()
    db.refresh(action)
    return _serialize_remediation(action, db)


@router.post("/remediation/approve", response_model=RemediationActionOut)
def approve_remediation(
    payload: RemediationApproveRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    action = (
        db.query(RemediationAction)
        .filter(RemediationAction.id == payload.remediation_id, RemediationAction.organization_id == current_user.organization_id)
        .first()
    )
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found.")
    if action.status != "dry_run":
        raise HTTPException(status_code=400, detail=f"Only dry_run actions can be approved (current status: {action.status}).")

    action.status = "approved"
    action.approved_by_user_id = current_user.id
    action.approval_note = payload.approval_note
    action.approved_at = datetime.now(timezone.utc)
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="remediation.approved",
        resource_type="remediation_action",
        resource_id=action.id,
        details={"note": payload.approval_note},
    )
    db.commit()
    db.refresh(action)
    return _serialize_remediation(action, db)


@router.post("/remediation/execute", response_model=RemediationActionOut)
def run_remediation(
    payload: RemediationExecuteRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if not payload.confirm_execution:
        raise HTTPException(status_code=400, detail="Explicit confirmation (confirm_execution=true) is required.")
    action = (
        db.query(RemediationAction)
        .filter(RemediationAction.id == payload.remediation_id, RemediationAction.organization_id == current_user.organization_id)
        .first()
    )
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found.")
    try:
        updated = execute_remediation(db, action, current_user.id, current_user.email)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _serialize_remediation(updated, db)


# ==================== REPORTS ====================

@router.post("/reports/generate", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportGenerateRequest,
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    if payload.account_id:
        acc = (
            db.query(CloudAccount)
            .filter(CloudAccount.id == payload.account_id, CloudAccount.organization_id == current_user.organization_id)
            .first()
        )
        if not acc:
            raise HTTPException(status_code=404, detail="Cloud account not found.")

    report = generate_security_report(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        report_format=payload.report_format,
        title=payload.title,
        account_id=payload.account_id,
        date_from=payload.date_from,
        date_to=payload.date_to,
        severity=payload.severity,
    )
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="report.generated",
        resource_type="generated_report",
        resource_id=report.id,
        details={"format": report.report_format, "includes_demo_data": report.includes_demo_data},
    )
    db.commit()
    return ReportOut.model_validate(report)


@router.get("/reports", response_model=list[ReportOut])
def list_reports(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(GeneratedReport)
        .filter(GeneratedReport.organization_id == current_user.organization_id)
        .order_by(GeneratedReport.created_at.desc())
        .limit(50)
        .all()
    )
    return [ReportOut.model_validate(r) for r in rows]


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    report = (
        db.query(GeneratedReport)
        .filter(GeneratedReport.id == report_id, GeneratedReport.organization_id == current_user.organization_id)
        .first()
    )
    if not report or not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="Report file not found.")
    media = "application/pdf" if report.report_format == "pdf" else "text/csv"
    download_name = f"ai-cloud-security-guardian-{report.id[:8]}.{report.report_format}"
    return FileResponse(report.file_path, media_type=media, filename=download_name)


# ==================== NOTIFICATIONS & AUDIT ====================

@router.get("/notifications")
def list_notifications(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(Notification)
        .filter(Notification.organization_id == current_user.organization_id)
        .order_by(Notification.created_at.desc())
        .limit(30)
        .all()
    )
    return {
        "unread_count": sum(1 for r in rows if not r.is_read),
        "items": [
            {
                "id": r.id,
                "severity": r.severity,
                "title": r.title,
                "message": r.message,
                "link": r.link,
                "is_read": r.is_read,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.patch("/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    notif = (
        db.query(Notification)
        .filter(Notification.id == notification_id, Notification.organization_id == current_user.organization_id)
        .first()
    )
    if not notif:
        raise HTTPException(status_code=404, detail="Notification not found.")
    notif.is_read = True
    db.commit()
    return {"id": notif.id, "is_read": True}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == current_user.organization_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "actor_email": r.actor_email or "system",
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details,
            "ip_address": r.ip_address,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
