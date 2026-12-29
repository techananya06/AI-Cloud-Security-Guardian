"""FastAPI main application entrypoint for AI Cloud Security Guardian."""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api import accounts, ai, auth, dashboard, findings, platform, scans
from app.core.config import settings
from app.core.logging import setup_logging
from app.core.middleware import RateLimitMiddleware
from app.db.session import Base, SessionLocal, engine
from app.services.seeder import seed_initial_data

setup_logging()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Starting %s v%s (%s)", settings.APP_NAME, settings.APP_VERSION, settings.ENVIRONMENT)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    except Exception:
        logger.exception("Initial seed failed")
    finally:
        db.close()
    yield
    logger.info("Shutting down %s", settings.APP_NAME)


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Enterprise AI-powered AWS Cloud Security Posture Management (CSPM) platform. "
        "Combines deterministic Boto3 scanning, internal risk scoring, compliance mapping, "
        "approval-gated remediation, and grounded Gemini AI explanations."
    ),
    openapi_url="/openapi.json",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
app.add_middleware(RateLimitMiddleware)


@app.exception_handler(Exception)
async def global_exception_handler(_request: Request, exc: Exception):
    logger.exception("Unhandled application error: %s", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal error occurred. Please try again."},
    )


def _health_payload() -> dict:
    db_ok = False
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "database": "connected" if db_ok else "error",
        "ai_provider": "gemini" if settings.GEMINI_API_KEY else "fallback_deterministic",
        "live_remediation_enabled": settings.ENABLE_LIVE_REMEDIATION,
        "demo_mode_enabled": settings.DEMO_MODE_ENABLED,
    }


@app.get("/health", tags=["Health"])
def health():
    return _health_payload()


@app.get(f"{settings.API_V1_PREFIX}/health", tags=["Health"])
def api_health():
    return _health_payload()


# Mount all modular API routers
prefix = settings.API_V1_PREFIX
app.include_router(auth.router, prefix=prefix)
app.include_router(accounts.router, prefix=prefix)
app.include_router(scans.router, prefix=prefix)
app.include_router(findings.router, prefix=prefix)
app.include_router(ai.router, prefix=prefix)
app.include_router(dashboard.router, prefix=prefix)
app.include_router(platform.router, prefix=prefix)
