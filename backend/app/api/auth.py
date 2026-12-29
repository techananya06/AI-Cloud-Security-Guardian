"""Authentication, RBAC user management, and profile endpoints."""
import re
import secrets
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_current_user, require_roles
from app.core.security import (
    create_access_token,
    create_refresh_token,
    hash_password,
    hash_token,
    revoke_token,
    verify_password,
)
from app.db.session import get_db
from app.models import Organization, User
from app.schemas.schemas import (
    AuthTokenResponse,
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    UserOut,
    UserProfileUpdate,
    UserRoleUpdate,
)
from app.services.audit import log_audit

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(3)}"


def _serialize_user(user: User, db: Session) -> UserOut:
    org = db.get(Organization, user.organization_id)
    return UserOut(
        id=user.id,
        organization_id=user.organization_id,
        organization_name=org.name if org else None,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        job_title=user.job_title,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _issue_session_response(user: User, response: Response, db: Session) -> AuthTokenResponse:
    access = create_access_token(user.id, user.organization_id, user.role)
    refresh = create_refresh_token(user.id, user.organization_id)
    response.set_cookie(
        key="guardian_access_token",
        value=access,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    return AuthTokenResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(user, db),
    )


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    email = payload.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")

    org = Organization(name=payload.organization_name.strip(), slug=_slugify(payload.organization_name))
    db.add(org)
    db.flush()

    user = User(
        organization_id=org.id,
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="admin",  # Org creator is Admin
        job_title=payload.job_title,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    log_audit(
        db,
        organization_id=org.id,
        user_id=user.id,
        actor_email=user.email,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
        details={"organization_name": org.name},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)
    return _issue_session_response(user, response, db)


@router.post("/login", response_model=AuthTokenResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    email = payload.email.lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        log_audit(
            db,
            actor_email=email,
            action="auth.login_failed",
            resource_type="user",
            details={"reason": "invalid_credentials"},
            ip_address=request.client.host if request.client else None,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated.")

    user.last_login_at = datetime.now(timezone.utc)
    log_audit(
        db,
        organization_id=user.organization_id,
        user_id=user.id,
        actor_email=user.email,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return _issue_session_response(user, response, db)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        revoke_token(auth_header.split(" ", 1)[1].strip())
    cookie_token = request.cookies.get("guardian_access_token")
    if cookie_token:
        revoke_token(cookie_token)
    response.delete_cookie("guardian_access_token")
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="auth.logout",
        resource_type="user",
        resource_id=current_user.id,
    )
    db.commit()
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _serialize_user(current_user, db)


@router.patch("/me", response_model=UserOut)
def update_profile(
    payload: UserProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip()
    if payload.job_title is not None:
        current_user.job_title = payload.job_title.strip()
    if payload.new_password:
        if not payload.current_password or not verify_password(payload.current_password, current_user.password_hash):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
        current_user.password_hash = hash_password(payload.new_password)
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="user.profile_updated",
        resource_type="user",
        resource_id=current_user.id,
    )
    db.commit()
    db.refresh(current_user)
    return _serialize_user(current_user, db)


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    raw_token = None
    if user:
        raw_token = secrets.token_urlsafe(24)
        user.reset_token_hash = hash_token(raw_token)
        user.reset_token_expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
        log_audit(
            db,
            organization_id=user.organization_id,
            user_id=user.id,
            actor_email=user.email,
            action="auth.forgot_password",
            resource_type="user",
            resource_id=user.id,
        )
        db.commit()
    resp = {"message": "If an account exists for that email, a password reset link has been prepared."}
    if settings.ENVIRONMENT != "production" and raw_token:
        resp["dev_reset_token"] = raw_token
    return resp


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    hashed = hash_token(payload.token)
    user = db.query(User).filter(User.reset_token_hash == hashed).first()
    if not user or not user.reset_token_expires_at:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token.")
    exp = user.reset_token_expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired.")

    user.password_hash = hash_password(payload.new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    log_audit(
        db,
        organization_id=user.organization_id,
        user_id=user.id,
        actor_email=user.email,
        action="auth.password_reset",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    return {"message": "Password reset successfully. You may now sign in."}


@router.get("/users", response_model=list[UserOut])
def list_org_users(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).filter(User.organization_id == current_user.organization_id).order_by(User.created_at.asc()).all()
    return [_serialize_user(u, db) for u in users]


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: str,
    payload: UserRoleUpdate,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == user_id, User.organization_id == current_user.organization_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    old_role = target.role
    target.role = payload.role
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="user.role_updated",
        resource_type="user",
        resource_id=target.id,
        details={"old_role": old_role, "new_role": payload.role},
    )
    db.commit()
    db.refresh(target)
    return _serialize_user(target, db)
