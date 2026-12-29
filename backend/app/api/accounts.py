"""AWS Cloud Account integration routes (cross-account IAM Role + ExternalId & Demo Mode)."""
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_current_user, require_roles
from app.core.security import decrypt_secret, encrypt_secret, generate_external_id
from app.db.session import get_db
from app.models import CloudAccount, CloudRegion, CloudResource, SecurityFinding, User
from app.scanners.aws_session import validate_aws_role
from app.schemas.schemas import AccountConnectRequest, CloudAccountOut, CloudRegionOut
from app.services.audit import create_notification, log_audit

router = APIRouter(prefix="/accounts", tags=["AWS Accounts"])


def _serialize_account(account: CloudAccount, db: Session) -> CloudAccountOut:
    res_count = db.query(CloudResource).filter(CloudResource.account_id == account.id).count()
    open_count = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.account_id == account.id,
            SecurityFinding.status.in_(["open", "in_progress"]),
        )
        .count()
    )
    return CloudAccountOut(
        id=account.id,
        name=account.name,
        aws_account_id=account.aws_account_id,
        role_arn=account.role_arn,
        default_region=account.default_region,
        status=account.status,
        status_message=account.status_message,
        is_demo=account.is_demo,
        read_only=account.read_only,
        regions=[CloudRegionOut.model_validate(r) for r in account.regions],
        resource_count=res_count,
        open_findings_count=open_count,
        last_validated_at=account.last_validated_at,
        last_scanned_at=account.last_scanned_at,
        created_at=account.created_at,
    )


@router.get("", response_model=list[CloudAccountOut])
def list_accounts(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    accounts = (
        db.query(CloudAccount)
        .filter(CloudAccount.organization_id == current_user.organization_id)
        .order_by(CloudAccount.created_at.desc())
        .all()
    )
    return [_serialize_account(a, db) for a in accounts]


@router.post("/connect", response_model=CloudAccountOut, status_code=status.HTTP_201_CREATED)
def connect_account(
    payload: AccountConnectRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    if payload.is_demo:
        if not settings.DEMO_MODE_ENABLED:
            raise HTTPException(status_code=403, detail="Demo mode is disabled on this server.")
        aws_id = payload.aws_account_id or "999900001111"
        existing = (
            db.query(CloudAccount)
            .filter(
                CloudAccount.organization_id == current_user.organization_id,
                CloudAccount.aws_account_id == aws_id,
            )
            .first()
        )
        if existing:
            return _serialize_account(existing, db)
        acc = CloudAccount(
            organization_id=current_user.organization_id,
            name=payload.name,
            aws_account_id=aws_id,
            role_arn=f"arn:aws:iam::{aws_id}:role/DemoReadOnlyGuardianRole",
            external_id_encrypted=encrypt_secret(generate_external_id()),
            default_region=payload.regions[0] if payload.regions else "us-east-1",
            status="connected",
            status_message="DEMO DATA — Simulated local AWS account ready for scanning.",
            is_demo=True,
            read_only=True,
            last_validated_at=now,
        )
    else:
        if not payload.role_arn:
            raise HTTPException(status_code=400, detail="IAM Role ARN is required for live AWS accounts. Never use root credentials or static keys.")
        m = re.search(r"::(\d{12}):role/", payload.role_arn)
        derived_id = m.group(1) if m else payload.aws_account_id
        if not derived_id:
            raise HTTPException(status_code=400, detail="Could not derive 12-digit AWS account ID from Role ARN.")
        ext_id = payload.external_id or generate_external_id()
        dup = (
            db.query(CloudAccount)
            .filter(
                CloudAccount.organization_id == current_user.organization_id,
                CloudAccount.aws_account_id == derived_id,
            )
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail="This AWS account ID is already connected in your organization.")

        default_reg = payload.regions[0] if payload.regions else settings.AWS_DEFAULT_REGION
        ok, msg, _ = validate_aws_role(payload.role_arn, ext_id, default_reg)
        acc = CloudAccount(
            organization_id=current_user.organization_id,
            name=payload.name,
            aws_account_id=derived_id,
            role_arn=payload.role_arn,
            external_id_encrypted=encrypt_secret(ext_id),
            default_region=default_reg,
            status="connected" if ok else "pending",
            status_message=msg,
            is_demo=False,
            read_only=True,
            last_validated_at=now if ok else None,
        )

    db.add(acc)
    db.flush()
    for reg in sorted(set(payload.regions or ["us-east-1"])):
        db.add(CloudRegion(account_id=acc.id, region_name=reg, is_enabled=True))

    create_notification(
        db,
        organization_id=current_user.organization_id,
        severity="info",
        title=f"Cloud account connected: {acc.name}",
        message=f"AWS Account {acc.aws_account_id}{' [DEMO DATA]' if acc.is_demo else ''} registered in read-only mode.",
        link="/accounts",
    )
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="account.connected",
        resource_type="cloud_account",
        resource_id=acc.id,
        details={"aws_account_id": acc.aws_account_id, "is_demo": acc.is_demo, "status": acc.status},
    )
    db.commit()
    db.refresh(acc)
    return _serialize_account(acc, db)


@router.get("/{account_id}", response_model=CloudAccountOut)
def get_account(account_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    acc = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == account_id, CloudAccount.organization_id == current_user.organization_id)
        .first()
    )
    if not acc:
        raise HTTPException(status_code=404, detail="Cloud account not found.")
    return _serialize_account(acc, db)


@router.post("/{account_id}/validate")
def validate_account(
    account_id: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    acc = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == account_id, CloudAccount.organization_id == current_user.organization_id)
        .first()
    )
    if not acc:
        raise HTTPException(status_code=404, detail="Cloud account not found.")

    now = datetime.now(timezone.utc)
    if acc.is_demo:
        ok, msg = True, "DEMO DATA — Simulated cross-account validation succeeded."
    else:
        if not acc.role_arn or not acc.external_id_encrypted:
            raise HTTPException(status_code=400, detail="Missing role configuration.")
        ok, msg, _ = validate_aws_role(acc.role_arn, decrypt_secret(acc.external_id_encrypted), acc.default_region)

    acc.status = "connected" if ok else "error"
    acc.status_message = msg
    acc.last_validated_at = now
    db.commit()
    return {"valid": ok, "status": acc.status, "message": msg, "is_demo": acc.is_demo}


@router.delete("/{account_id}", status_code=status.HTTP_200_OK)
def disconnect_account(
    account_id: str,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    acc = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == account_id, CloudAccount.organization_id == current_user.organization_id)
        .first()
    )
    if not acc:
        raise HTTPException(status_code=404, detail="Cloud account not found.")
    name, aws_id = acc.name, acc.aws_account_id
    db.delete(acc)
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="account.disconnected",
        resource_type="cloud_account",
        resource_id=account_id,
        details={"name": name, "aws_account_id": aws_id},
    )
    db.commit()
    return {"message": f"Disconnected AWS account '{name}' ({aws_id})."}
