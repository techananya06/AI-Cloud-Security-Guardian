"""Internal Cloud Risk Scoring Engine (0–100 scale, NOT an official AWS/compliance score)."""
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models import SecurityFinding, ScanJob, CloudResource

SEVERITY_BASE = {
    "critical": 90.0,
    "high": 72.0,
    "medium": 48.0,
    "low": 24.0,
    "informational": 10.0,
}

EXPOSURE_MULTIPLIER = {
    "public": 1.18,
    "internet_facing": 1.10,
    "internal": 0.92,
    "private": 0.82,
}

CRITICALITY_MULTIPLIER = {
    "critical": 1.15,
    "high": 1.05,
    "medium": 0.95,
    "low": 0.82,
}

POSTURE_PENALTY = {
    "critical": 11.5,
    "high": 6.5,
    "medium": 3.0,
    "low": 1.0,
    "informational": 0.25,
}

METHODOLOGY_DESCRIPTION = {
    "disclaimer": "Internal heuristic score computed from detected findings. This is NOT an official AWS Security Hub, CIS, or compliance certification score.",
    "finding_score_formula": "clamp(0, 100, SeverityBase × (0.55 + 0.25·Exploitability + 0.20·BusinessImpact) × ExposureMultiplier × CriticalityMultiplier)",
    "overall_score_formula": "clamp(0, 100, 100 - min(95, (weighted_penalty / max(1.0, log2(total_resources + 2)))))",
    "weights": {
        "severity_base": SEVERITY_BASE,
        "exposure_multiplier": EXPOSURE_MULTIPLIER,
        "criticality_multiplier": CRITICALITY_MULTIPLIER,
        "posture_penalty_per_open_finding": POSTURE_PENALTY,
    },
}


def compute_finding_risk_score(
    *,
    severity: str,
    exposure: str = "private",
    criticality: str = "medium",
    exploitability: float = 0.6,
    business_impact: float = 0.6,
) -> float:
    base = SEVERITY_BASE.get(severity.lower(), 40.0)
    factor = 0.55 + (0.25 * max(0.1, min(1.0, exploitability))) + (0.20 * max(0.1, min(1.0, business_impact)))
    exp_mult = EXPOSURE_MULTIPLIER.get(exposure.lower(), 1.0)
    crit_mult = CRITICALITY_MULTIPLIER.get(criticality.lower(), 1.0)
    score = base * factor * exp_mult * crit_mult
    return round(max(1.0, min(100.0, score)), 1)


def compute_posture_score(findings: List[Dict[str, Any]], total_resources: int) -> float:
    """Compute overall cloud security posture score (0–100, higher is safer)."""
    import math
    open_findings = [f for f in findings if f.get("status", "open") in ("open", "in_progress")]
    if not open_findings:
        return 100.0
    penalty = sum(POSTURE_PENALTY.get(str(f.get("severity", "medium")).lower(), 2.0) for f in open_findings)
    scale = max(1.0, math.log2(max(total_resources, 1) + 2) / 3.0)
    normalized_penalty = min(94.0, penalty / scale)
    return round(max(6.0, 100.0 - normalized_penalty), 1)


def get_org_risk_summary(db: Session, organization_id: str, account_id: str | None = None) -> Dict[str, Any]:
    fq = db.query(SecurityFinding).filter(SecurityFinding.organization_id == organization_id)
    rq = db.query(CloudResource).filter(CloudResource.organization_id == organization_id)
    if account_id:
        fq = fq.filter(SecurityFinding.account_id == account_id)
        rq = rq.filter(CloudResource.account_id == account_id)

    all_findings = fq.all()
    open_findings = [f for f in all_findings if f.status in ("open", "in_progress")]
    total_resources = rq.count()

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in open_findings:
        sev = f.severity.lower()
        if sev in counts:
            counts[sev] += 1

    overall_score = compute_posture_score(
        [{"severity": f.severity, "status": f.status} for f in open_findings],
        total_resources,
    )

    risk_rating = (
        "Low Risk" if overall_score >= 85
        else "Moderate Risk" if overall_score >= 65
        else "Elevated Risk" if overall_score >= 45
        else "Critical Risk"
    )

    return {
        "overall_score": overall_score,
        "security_posture_percentage": overall_score,
        "risk_rating": risk_rating,
        "total_resources": total_resources,
        "total_findings": len(all_findings),
        "open_findings": len(open_findings),
        "resolved_findings": sum(1 for f in all_findings if f.status == "resolved"),
        "critical_count": counts["critical"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "informational_count": counts["informational"],
        "is_internal_score": True,
        "methodology": METHODOLOGY_DESCRIPTION,
    }


def get_org_risk_trends(db: Session, organization_id: str, account_id: str | None = None, limit: int = 20) -> List[Dict[str, Any]]:
    q = db.query(ScanJob).filter(
        ScanJob.organization_id == organization_id,
        ScanJob.status.in_(["completed", "completed_with_errors"]),
    )
    if account_id:
        q = q.filter(ScanJob.account_id == account_id)
    scans = q.order_by(ScanJob.completed_at.asc(), ScanJob.created_at.asc()).limit(limit).all()
    return [
        {
            "scan_id": s.id,
            "date": (s.completed_at or s.created_at).isoformat(),
            "security_score": round(s.security_score, 1),
            "findings_total": s.findings_total,
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "medium_count": s.medium_count,
            "low_count": s.low_count,
            "resources_scanned": s.resources_scanned,
            "is_demo": s.is_demo,
        }
        for s in scans
    ]
