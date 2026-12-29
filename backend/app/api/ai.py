"""AI Security Analyst routes (finding analysis, grounded chatbot, history)."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.ai.analyst import analyze_finding, chat_with_analyst
from app.core.config import settings
from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import AIAnalysisHistory, SecurityFinding, User
from app.schemas.schemas import AIAnalyzeRequest, AIChatRequest
from app.services.audit import log_audit

router = APIRouter(prefix="/ai", tags=["AI Security Analyst"])


@router.get("/status")
def ai_provider_status(current_user: User = Depends(get_current_user)):
    configured = bool(settings.GEMINI_API_KEY)
    return {
        "gemini_configured": configured,
        "active_provider": "gemini" if configured else "fallback_deterministic",
        "model_name": settings.GEMINI_MODEL if configured else "guardian-rule-explainer-v1",
        "note": "Gemini API active." if configured else "GEMINI_API_KEY not set — using deterministic rule-grounded fallback explanations.",
    }


@router.post("/analyze")
async def analyze_security_finding(
    payload: AIAnalyzeRequest,
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    finding = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.id == payload.finding_id,
            SecurityFinding.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Security finding not found.")

    result = await analyze_finding(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        finding=finding,
    )
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="ai.analyze_finding",
        resource_type="security_finding",
        resource_id=finding.id,
        details={"provider": result["provider"]},
    )
    db.commit()
    return result


@router.post("/chat")
async def ai_security_chat(
    payload: AIChatRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    result = await chat_with_analyst(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        message=payload.message,
        account_id=payload.account_id,
    )
    log_audit(
        db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
        action="ai.chat",
        resource_type="ai_analysis_history",
        resource_id=result["id"],
        details={"provider": result["provider"]},
    )
    db.commit()
    return result


@router.get("/history")
def list_ai_history(
    interaction_type: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AIAnalysisHistory).filter(AIAnalysisHistory.organization_id == current_user.organization_id)
    if interaction_type:
        q = q.filter(AIAnalysisHistory.interaction_type == interaction_type)
    rows = q.order_by(AIAnalysisHistory.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "finding_id": r.finding_id,
            "interaction_type": r.interaction_type,
            "provider": r.provider,
            "model_name": r.model_name,
            "prompt_summary": r.prompt_summary,
            "response_payload": r.response_payload,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
