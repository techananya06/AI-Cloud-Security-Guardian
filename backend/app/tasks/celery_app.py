"""Celery application and asynchronous scan task with seamless eager/local fallback."""
import logging
from typing import List, Optional
from celery import Celery

from app.core.config import settings
from app.db.session import SessionLocal

logger = logging.getLogger(__name__)

celery_app = Celery(
    "cloud_security_guardian",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_always_eager=settings.CELERY_TASK_ALWAYS_EAGER,
)


@celery_app.task(name="guardian.execute_scan_job")
def execute_scan_job_task(
    scan_job_id: str,
    regions: Optional[List[str]] = None,
    services: Optional[List[str]] = None,
) -> dict:
    from app.scanners.orchestrator import run_account_scan

    db = SessionLocal()
    try:
        job = run_account_scan(db, scan_job_id, regions=regions, services=services)
        return {
            "scan_job_id": job.id,
            "status": job.status,
            "resources_scanned": job.resources_scanned,
            "findings_total": job.findings_total,
        }
    finally:
        db.close()
