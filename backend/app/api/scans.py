"""Security scan execution and cloud resource inventory routes."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import CloudAccount, CloudResource, ScanJob, SecurityFinding, User
from app.scanners.orchestrator import ALL_SERVICES, run_account_scan
from app.schemas.schemas import CloudResourceOut, ScanJobOut, ScanResultOut, StartScanRequest

router = APIRouter(tags=["Scanning & Inventory"])


def _serialize_scan(job: ScanJob, db: Session, include_results: bool = False) -> ScanJobOut:
    acc = db.get(CloudAccount, job.account_id)
    return ScanJobOut(
        id=job.id,
        account_id=job.account_id,
        account_name=acc.name if acc else None,
        status=job.status,
        scan_mode=job.scan_mode,
        execution_backend=job.execution_backend,
        regions_scanned=job.regions_scanned or [],
        services_scanned=job.services_scanned or [],
        resources_scanned=job.resources_scanned,
        findings_total=job.findings_total,
        critical_count=job.critical_count,
        high_count=job.high_count,
        medium_count=job.medium_count,
        low_count=job.low_count,
        info_count=job.info_count,
        security_score=job.security_score,
        error_message=job.error_message,
        is_demo=job.is_demo,
        started_at=job.started_at,
        completed_at=job.completed_at,
        created_at=job.created_at,
        results=[ScanResultOut.model_validate(r) for r in job.results] if include_results else [],
    )


@router.post("/scans/start", response_model=ScanJobOut, status_code=status.HTTP_201_CREATED)
def start_scan(
    payload: StartScanRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    account = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == payload.account_id, CloudAccount.organization_id == current_user.organization_id)
        .first()
    )
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found.")

    regions = payload.regions or [r.region_name for r in account.regions if r.is_enabled] or [account.default_region]
    services = payload.services or ALL_SERVICES

    use_celery = not settings.CELERY_TASK_ALWAYS_EAGER
    job = ScanJob(
        organization_id=current_user.organization_id,
        account_id=account.id,
        triggered_by_user_id=current_user.id,
        status="pending",
        scan_mode="demo" if account.is_demo else "live",
        execution_backend="celery" if use_celery else "local",
        regions_scanned=regions,
        services_scanned=services,
        is_demo=account.is_demo,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    if use_celery:
        try:
            from app.tasks.celery_app import execute_scan_job_task
            execute_scan_job_task.delay(job.id, regions=regions, services=services)
            return _serialize_scan(job, db, include_results=True)
        except Exception:
            job.execution_backend = "local"
            db.commit()

    completed_job = run_account_scan(db, job.id, regions=regions, services=services)
    db.refresh(completed_job)
    return _serialize_scan(completed_job, db, include_results=True)


@router.get("/scans", response_model=list[ScanJobOut])
def list_scans(
    account_id: Optional[str] = None,
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ScanJob).filter(ScanJob.organization_id == current_user.organization_id)
    if account_id:
        q = q.filter(ScanJob.account_id == account_id)
    jobs = q.order_by(ScanJob.created_at.desc()).limit(limit).all()
    return [_serialize_scan(j, db, include_results=True) for j in jobs]


@router.get("/scans/{scan_id}", response_model=ScanJobOut)
def get_scan(scan_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = (
        db.query(ScanJob)
        .filter(ScanJob.id == scan_id, ScanJob.organization_id == current_user.organization_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return _serialize_scan(job, db, include_results=True)


@router.get("/scans/{scan_id}/results")
def get_scan_results(scan_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = (
        db.query(ScanJob)
        .filter(ScanJob.id == scan_id, ScanJob.organization_id == current_user.organization_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    findings = db.query(SecurityFinding).filter(SecurityFinding.scan_job_id == job.id).order_by(SecurityFinding.risk_score.desc()).all()
    return {
        "scan": _serialize_scan(job, db, include_results=True),
        "findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "status": f.status,
                "region": f.region,
                "service": f.service,
                "is_demo": f.is_demo,
            }
            for f in findings
        ],
    }


@router.get("/resources")
def list_resources(
    account_id: Optional[str] = None,
    region: Optional[str] = None,
    resource_type: Optional[str] = None,
    service: Optional[str] = None,
    exposure: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(CloudResource).filter(CloudResource.organization_id == current_user.organization_id)
    if account_id:
        q = q.filter(CloudResource.account_id == account_id)
    if region:
        q = q.filter(CloudResource.region == region)
    if resource_type:
        q = q.filter(CloudResource.resource_type == resource_type)
    if service:
        q = q.filter(CloudResource.service == service)
    if exposure:
        q = q.filter(CloudResource.exposure == exposure)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(or_(CloudResource.resource_name.ilike(term), CloudResource.resource_arn.ilike(term), CloudResource.resource_id.ilike(term)))

    total = q.count()
    items = q.order_by(CloudResource.last_seen_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    acc_map = {a.id: a.name for a in db.query(CloudAccount).filter(CloudAccount.organization_id == current_user.organization_id).all()}

    out = []
    for r in items:
        open_f = db.query(SecurityFinding).filter(
            SecurityFinding.resource_db_id == r.id,
            SecurityFinding.status.in_(["open", "in_progress"]),
        ).count()
        out.append(CloudResourceOut(
            id=r.id,
            account_id=r.account_id,
            account_name=acc_map.get(r.account_id),
            resource_id=r.resource_id,
            resource_arn=r.resource_arn,
            resource_name=r.resource_name,
            resource_type=r.resource_type,
            service=r.service,
            region=r.region,
            exposure=r.exposure,
            criticality=r.criticality,
            tags=r.tags or {},
            configuration=r.configuration or {},
            is_demo=r.is_demo,
            open_findings_count=open_f,
            last_seen_at=r.last_seen_at,
        ))
    return {"items": out, "total": total, "page": page, "page_size": page_size}
