"""Dashboard summary and Risk Scoring/Trends endpoints computed strictly from real DB records."""
from collections import Counter
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.db.session import get_db
from app.models import (
    AuditLog,
    CloudAccount,
    CloudResource,
    ScanJob,
    SecurityFinding,
    User,
)
from app.services.risk_engine import (
    compute_posture_score,
    get_org_risk_summary,
    get_org_risk_trends,
)

router = APIRouter(tags=["Dashboard & Risk Analytics"])


@router.get("/dashboard/summary")
def dashboard_summary(
    account_id: Optional[str] = None,
    region: Optional[str] = None,
    severity: Optional[str] = None,
    resource_type: Optional[str] = None,
    status: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org_id = current_user.organization_id

    acc_q = db.query(CloudAccount).filter(CloudAccount.organization_id == org_id)
    if account_id:
        acc_q = acc_q.filter(CloudAccount.id == account_id)
    accounts = acc_q.all()
    has_demo_data = any(a.is_demo for a in accounts)

    res_q = db.query(CloudResource).filter(CloudResource.organization_id == org_id)
    if account_id:
        res_q = res_q.filter(CloudResource.account_id == account_id)
    if region:
        res_q = res_q.filter(CloudResource.region == region)
    if resource_type:
        res_q = res_q.filter(CloudResource.resource_type == resource_type)
    resources = res_q.all()
    res_map = {r.id: r for r in resources}

    f_q = db.query(SecurityFinding).filter(SecurityFinding.organization_id == org_id)
    if account_id:
        f_q = f_q.filter(SecurityFinding.account_id == account_id)
    if region:
        f_q = f_q.filter(SecurityFinding.region == region)
    if severity:
        f_q = f_q.filter(SecurityFinding.severity == severity.lower())
    if resource_type:
        f_q = f_q.filter(SecurityFinding.resource_type == resource_type)
    if status:
        f_q = f_q.filter(SecurityFinding.status == status.lower())
    if date_from:
        f_q = f_q.filter(SecurityFinding.last_detected_at >= date_from)
    if date_to:
        f_q = f_q.filter(SecurityFinding.last_detected_at <= date_to)
    findings = f_q.all()

    open_findings = [f for f in findings if f.status in ("open", "in_progress")]

    sev_counter = Counter(f.severity.lower() for f in open_findings)
    cat_counter = Counter(f.risk_category for f in open_findings)
    svc_counter = Counter(f.service.upper() for f in open_findings)

    # Top 5 risky resources
    res_scores: dict[str, dict] = {}
    for f in open_findings:
        entry = res_scores.setdefault(
            f.resource_db_id,
            {
                "resource_db_id": f.resource_db_id,
                "resource_name": res_map[f.resource_db_id].resource_name if f.resource_db_id in res_map else f.resource_type,
                "resource_type": f.resource_type,
                "service": f.service,
                "region": f.region,
                "exposure": res_map[f.resource_db_id].exposure if f.resource_db_id in res_map else "unknown",
                "findings_count": 0,
                "critical_count": 0,
                "max_risk_score": 0.0,
                "cumulative_risk": 0.0,
                "is_demo": f.is_demo,
            },
        )
        entry["findings_count"] += 1
        if f.severity == "critical":
            entry["critical_count"] += 1
        entry["max_risk_score"] = max(entry["max_risk_score"], f.risk_score)
        entry["cumulative_risk"] = round(entry["cumulative_risk"] + f.risk_score, 1)

    top_risky = sorted(
        res_scores.values(),
        key=lambda x: (x["critical_count"], x["cumulative_risk"]),
        reverse=True,
    )[:5]

    score = compute_posture_score(
        [{"severity": f.severity, "status": f.status} for f in open_findings],
        len(resources),
    )

    recent_scans_q = db.query(ScanJob).filter(ScanJob.organization_id == org_id)
    if account_id:
        recent_scans_q = recent_scans_q.filter(ScanJob.account_id == account_id)
    recent_scans = recent_scans_q.order_by(ScanJob.created_at.desc()).limit(6).all()
    acc_name_map = {a.id: a.name for a in accounts}

    activities = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(10)
        .all()
    )

    trends = get_org_risk_trends(db, org_id, account_id, limit=15)

    # Available filter options from actual DB
    all_regions = sorted({r.region for r in db.query(CloudResource).filter(CloudResource.organization_id == org_id).all()})

    return {
        "kpis": {
            "total_accounts": len(accounts),
            "total_resources": len(resources),
            "total_findings": len(findings),
            "open_findings": len(open_findings),
            "critical_findings": sev_counter.get("critical", 0),
            "high_findings": sev_counter.get("high", 0),
            "medium_findings": sev_counter.get("medium", 0),
            "low_findings": sev_counter.get("low", 0),
            "resolved_findings": sum(1 for f in findings if f.status == "resolved"),
            "overall_security_score": score,
        },
        "risk_distribution": [
            {"name": "Critical", "value": sev_counter.get("critical", 0), "color": "#ef4444"},
            {"name": "High", "value": sev_counter.get("high", 0), "color": "#f97316"},
            {"name": "Medium", "value": sev_counter.get("medium", 0), "color": "#eab308"},
            {"name": "Low", "value": sev_counter.get("low", 0), "color": "#38bdf8"},
            {"name": "Info", "value": sev_counter.get("informational", 0), "color": "#64748b"},
        ],
        "category_breakdown": [
            {"category": k, "count": v}
            for k, v in cat_counter.most_common(8)
        ],
        "service_breakdown": [
            {"service": k, "count": v}
            for k, v in svc_counter.most_common()
        ],
        "score_trend": trends,
        "top_risky_resources": top_risky,
        "recent_scans": [
            {
                "id": s.id,
                "account_name": acc_name_map.get(s.account_id, "AWS Account"),
                "status": s.status,
                "scan_mode": s.scan_mode,
                "resources_scanned": s.resources_scanned,
                "findings_total": s.findings_total,
                "critical_count": s.critical_count,
                "security_score": s.security_score,
                "is_demo": s.is_demo,
                "created_at": s.created_at.isoformat(),
            }
            for s in recent_scans
        ],
        "recent_activities": [
            {
                "id": a.id,
                "action": a.action,
                "actor_email": a.actor_email or "system",
                "resource_type": a.resource_type,
                "details": a.details,
                "created_at": a.created_at.isoformat(),
            }
            for a in activities
        ],
        "available_regions": all_regions,
        "has_demo_data": has_demo_data,
        "score_disclaimer": "Internal risk posture score calculated from active database findings; not an official AWS or compliance score.",
    }


@router.get("/risk/score")
def risk_score(
    account_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_org_risk_summary(db, current_user.organization_id, account_id)


@router.get("/risk/trends")
def risk_trends(
    account_id: Optional[str] = None,
    limit: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return {"trends": get_org_risk_trends(db, current_user.organization_id, account_id, limit=limit)}
