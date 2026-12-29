"""Security findings and deterministic rules registry routes."""
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import (
    AIAnalysisHistory,
    CloudAccount,
    CloudResource,
    RemediationAction,
    SecurityFinding,
    SecurityRule,
    User,
)
from app.schemas.schemas import FindingStatusUpdate, SecurityFindingOut, SecurityRuleOut
from app.security_rules import sync_rules_to_db
from app.services.audit import log_audit

router = APIRouter(tags=["Findings & Rules"])


def _serialize_finding(
    f: SecurityFinding,
    acc_map: dict[str, str],
    res_map: dict[str, CloudResource],
    rule_map: dict[str, SecurityRule],
) -> SecurityFindingOut:
    res = res_map.get(f.resource_db_id)
    rule = rule_map.get(f.rule_id)
    return SecurityFindingOut(
        id=f.id,
        account_id=f.account_id,
        account_name=acc_map.get(f.account_id),
        resource_db_id=f.resource_db_id,
        resource_name=res.resource_name if res else None,
        resource_arn=res.resource_arn if res else None,
        resource_exposure=res.exposure if res else None,
        scan_job_id=f.scan_job_id,
        rule_id=f.rule_id,
        rule_name=rule.name if rule else f.rule_id,
        title=f.title,
        description=f.description,
        severity=f.severity,
        risk_category=f.risk_category,
        risk_score=f.risk_score,
        status=f.status,
        region=f.region,
        service=f.service,
        resource_type=f.resource_type,
        evidence=f.evidence or {},
        remediation_summary=f.remediation_summary,
        remediation_supported=rule.remediation_supported if rule else False,
        references=rule.references if rule else [],
        compliance_mappings=rule.compliance_mappings if rule else [],
        is_demo=f.is_demo,
        first_detected_at=f.first_detected_at,
        last_detected_at=f.last_detected_at,
        resolved_at=f.resolved_at,
        created_at=f.created_at,
    )


@router.get("/findings")
def list_findings(
    account_id: Optional[str] = None,
    region: Optional[str] = None,
    severity: Optional[str] = None,
    resource_type: Optional[str] = None,
    service: Optional[str] = None,
    status: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    search: Optional[str] = None,
    sort_by: str = Query(default="risk_score"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityFinding).filter(SecurityFinding.organization_id == current_user.organization_id)
    if account_id:
        q = q.filter(SecurityFinding.account_id == account_id)
    if region:
        q = q.filter(SecurityFinding.region == region)
    if severity:
        q = q.filter(SecurityFinding.severity == severity.lower())
    if resource_type:
        q = q.filter(SecurityFinding.resource_type == resource_type)
    if service:
        q = q.filter(SecurityFinding.service == service.lower())
    if status:
        q = q.filter(SecurityFinding.status == status.lower())
    if date_from:
        q = q.filter(SecurityFinding.last_detected_at >= date_from)
    if date_to:
        q = q.filter(SecurityFinding.last_detected_at <= date_to)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(or_(
            SecurityFinding.title.ilike(term),
            SecurityFinding.rule_id.ilike(term),
            SecurityFinding.description.ilike(term),
            SecurityFinding.risk_category.ilike(term),
        ))

    total = q.count()
    order_col = SecurityFinding.last_detected_at.desc() if sort_by == "date" else SecurityFinding.risk_score.desc()
    rows = q.order_by(order_col, SecurityFinding.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    acc_map = {a.id: a.name for a in db.query(CloudAccount).filter(CloudAccount.organization_id == current_user.organization_id).all()}
    res_ids = {r.resource_db_id for r in rows}
    res_map = {r.id: r for r in db.query(CloudResource).filter(CloudResource.id.in_(res_ids)).all()} if res_ids else {}
    rule_map = {rl.id: rl for rl in db.query(SecurityRule).all()}

    return {
        "items": [_serialize_finding(r, acc_map, res_map, rule_map) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/findings/{finding_id}")
def get_finding_detail(
    finding_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    f = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.id == finding_id, SecurityFinding.organization_id == current_user.organization_id)
        .first()
    )
    if not f:
        raise HTTPException(status_code=404, detail="Security finding not found.")

    acc = db.get(CloudAccount, f.account_id)
    res = db.get(CloudResource, f.resource_db_id)
    rule = db.get(SecurityRule, f.rule_id)

    ai_history = (
        db.query(AIAnalysisHistory)
        .filter(AIAnalysisHistory.finding_id == f.id, AIAnalysisHistory.organization_id == current_user.organization_id)
        .order_by(AIAnalysisHistory.created_at.desc())
        .limit(5)
        .all()
    )
    remediations = (
        db.query(RemediationAction)
        .filter(RemediationAction.finding_id == f.id, RemediationAction.organization_id == current_user.organization_id)
        .order_by(RemediationAction.created_at.desc())
        .all()
    )

    return {
        "finding": _serialize_finding(
            f,
            {acc.id: acc.name} if acc else {},
            {res.id: res} if res else {},
            {rule.id: rule} if rule else {},
        ),
        "resource_configuration": res.configuration if res else {},
        "ai_analyses": [
            {
                "id": a.id,
                "provider": a.provider,
                "model_name": a.model_name,
                "created_at": a.created_at.isoformat(),
                **a.response_payload,
            }
            for a in ai_history
        ],
        "remediation_actions": [
            {
                "id": ra.id,
                "action_type": ra.action_type,
                "status": ra.status,
                "expected_impact": ra.expected_impact,
                "before_config": ra.before_config,
                "after_config": ra.after_config,
                "preconditions": ra.preconditions,
                "verified_resolved": ra.verified_resolved,
                "execution_log": ra.execution_log,
                "created_at": ra.created_at.isoformat(),
            }
            for ra in remediations
        ],
    }


@router.patch("/findings/{finding_id}/status", response_model=SecurityFindingOut)
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    f = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.id == finding_id, SecurityFinding.organization_id == current_user.organization_id)
        .first()
    )
    if not f:
        raise HTTPException(status_code=404, detail="Security finding not found.")

    old_status = f.status
    f.status = payload.status
    f.resolved_at = datetime.now(timezone.utc) if payload.status == "resolved" else None

    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="finding.status_updated",
        resource_type="security_finding",
        resource_id=f.id,
        details={"old_status": old_status, "new_status": payload.status, "note": payload.note},
    )
    db.commit()
    db.refresh(f)

    # Re-evaluate compliance for affected account
    acc = db.get(CloudAccount, f.account_id)
    if acc:
        from app.compliance.service import evaluate_account_compliance
        evaluate_account_compliance(db, acc)

    res = db.get(CloudResource, f.resource_db_id)
    rule = db.get(SecurityRule, f.rule_id)
    return _serialize_finding(
        f,
        {acc.id: acc.name} if acc else {},
        {res.id: res} if res else {},
        {rule.id: rule} if rule else {},
    )


@router.get("/rules", response_model=list[SecurityRuleOut])
def list_security_rules(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sync_rules_to_db(db)
    rules = db.query(SecurityRule).order_by(SecurityRule.id.asc()).all()
    return [SecurityRuleOut.model_validate(r) for r in rules]
