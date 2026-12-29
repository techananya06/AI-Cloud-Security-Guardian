"""Helpers for immutable audit logging and user/org notifications."""
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session
from app.models import AuditLog, Notification


def log_audit(
    db: Session,
    *,
    action: str,
    resource_type: str,
    organization_id: Optional[str] = None,
    user_id: Optional[str] = None,
    actor_email: Optional[str] = None,
    resource_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        user_id=user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details or {},
        ip_address=ip_address,
    )
    db.add(entry)
    return entry


def create_notification(
    db: Session,
    *,
    organization_id: str,
    title: str,
    message: str,
    severity: str = "info",
    user_id: Optional[str] = None,
    link: Optional[str] = None,
) -> Notification:
    notif = Notification(
        organization_id=organization_id,
        user_id=user_id,
        severity=severity,
        title=title,
        message=message,
        link=link,
    )
    db.add(notif)
    return notif
