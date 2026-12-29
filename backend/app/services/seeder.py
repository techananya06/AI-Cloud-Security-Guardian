"""Database initializer and realistic Demo Mode seeder (clearly tagged DEMO DATA)."""
import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.compliance.service import sync_compliance_controls
from app.core.config import settings
from app.core.security import encrypt_secret, generate_external_id, hash_password
from app.models import CloudAccount, CloudRegion, Organization, ScanJob, User
from app.scanners.orchestrator import ALL_SERVICES, run_account_scan
from app.security_rules import sync_rules_to_db

logger = logging.getLogger(__name__)


def seed_initial_data(db: Session) -> None:
    """Sync security rules & compliance controls; optionally seed demo org, users, account, and historical scans."""
    sync_rules_to_db(db)
    sync_compliance_controls(db)

    if not settings.SEED_DEMO_DATA:
        return

    demo_org = db.query(Organization).filter(Organization.slug == "guardian-demo-org").first()
    if demo_org:
        return

    logger.info("Seeding local DEMO DATA environment (account clearly marked is_demo=True)...")
    demo_org = Organization(name="Acme Cloud Security (Demo)", slug="guardian-demo-org")
    db.add(demo_org)
    db.flush()

    admin = User(
        organization_id=demo_org.id,
        email="admin@guardian.demo",
        full_name="Aarav Sharma",
        password_hash=hash_password("Guardian123!"),
        role="admin",
        job_title="Principal Cloud Security Architect",
    )
    analyst = User(
        organization_id=demo_org.id,
        email="analyst@guardian.demo",
        full_name="Maya Patel",
        password_hash=hash_password("Guardian123!"),
        role="analyst",
        job_title="Senior Security Analyst",
    )
    viewer = User(
        organization_id=demo_org.id,
        email="viewer@guardian.demo",
        full_name="Daniel Kim",
        password_hash=hash_password("Guardian123!"),
        role="viewer",
        job_title="Engineering Lead (Read-Only)",
    )
    db.add_all([admin, analyst, viewer])
    db.flush()

    demo_account = CloudAccount(
        organization_id=demo_org.id,
        name="Production AWS (DEMO DATA)",
        aws_account_id="999900001111",
        role_arn="arn:aws:iam::999900001111:role/DemoReadOnlyGuardianRole",
        external_id_encrypted=encrypt_secret(generate_external_id()),
        default_region="us-east-1",
        status="connected",
        status_message="DEMO DATA — Simulated local AWS environment for testing without credentials.",
        is_demo=True,
        read_only=True,
        last_validated_at=datetime.now(timezone.utc),
    )
    db.add(demo_account)
    db.flush()
    for reg in ("us-east-1", "us-west-2"):
        db.add(CloudRegion(account_id=demo_account.id, region_name=reg, is_enabled=True))
    db.commit()

    # Seed two historical trend points from previous simulated baseline runs + current live demo scan
    now = datetime.now(timezone.utc)
    hist_points = [
        (now - timedelta(days=21), 38.4, 16, 6, 4, 4, 2, 10),
        (now - timedelta(days=14), 44.2, 15, 5, 4, 4, 2, 11),
        (now - timedelta(days=7), 49.0, 14, 5, 3, 4, 2, 12),
    ]
    for ts, score, total_f, c, h, m, l, res_cnt in hist_points:
        db.add(
            ScanJob(
                organization_id=demo_org.id,
                account_id=demo_account.id,
                triggered_by_user_id=admin.id,
                status="completed",
                scan_mode="demo",
                execution_backend="local",
                regions_scanned=["us-east-1", "us-west-2"],
                services_scanned=ALL_SERVICES,
                resources_scanned=res_cnt,
                findings_total=total_f,
                critical_count=c,
                high_count=h,
                medium_count=m,
                low_count=l,
                info_count=0,
                security_score=score,
                is_demo=True,
                started_at=ts,
                completed_at=ts + timedelta(seconds=8),
                created_at=ts,
            )
        )
    db.commit()

    # Execute actual deterministic demo scan so resources, findings & compliance match real rules
    latest_job = ScanJob(
        organization_id=demo_org.id,
        account_id=demo_account.id,
        triggered_by_user_id=admin.id,
        status="pending",
        scan_mode="demo",
        execution_backend="local",
        regions_scanned=["us-east-1", "us-west-2"],
        services_scanned=ALL_SERVICES,
        is_demo=True,
    )
    db.add(latest_job)
    db.commit()
    db.refresh(latest_job)
    run_account_scan(db, latest_job.id, regions=["us-east-1", "us-west-2"], services=ALL_SERVICES)
    logger.info("Demo seeding complete. Login: admin@guardian.demo / Guardian123!")
