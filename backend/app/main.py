from contextlib import asynccontextmanager
import logging
import os

from app.db import audit as _audit
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.api.routes.auth import router as auth_router
from app.api.routes.audit import router as audit_router
from app.api.routes.certificates import router as certificates_router
from app.api.routes.components import router as components_router
from app.api.routes.dual_risk import router as dual_risk_router
from app.api.routes.evidence import router as evidence_router
from app.api.routes.hbom import router as hbom_router
from app.api.routes.monitoring import router as monitoring_router
from app.api.routes.sbom import router as sbom_router
from app.api.routes.suppliers import router as suppliers_router
from app.api.routes.threat_feeds import router as threat_feeds_router
from app.api.routes.vex import router as vex_router
from app.api.routes.vulnerabilities import router as vulnerabilities_router
from app.db.session import SessionLocal, get_db
from app.models.user import UserRole
from app.services.auth_service import UserConflict, create_user
from app.services.exceptions import (
    InvalidAssociationReference,
    InvalidResourceInput,
    ResourceConflict,
    ResourceNotFound,
)

logger = logging.getLogger(__name__)


def _bootstrap_admin_from_env() -> None:
    """Idempotently create an initial admin user when cloud bootstrap env vars are provided."""
    username = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "").strip()
    password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
    if not username or not password:
        return
    with SessionLocal() as db:
        try:
            create_user(db, username, password, role=UserRole.ADMIN)
            logger.info("Bootstrapped initial admin account '%s' from environment.", username)
        except UserConflict:
            pass
        except Exception as exc:
            logger.warning("Admin bootstrap skipped: %s", exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _bootstrap_admin_from_env()
    yield


app = FastAPI(title="SupplyChain Sentinel: TrustVerify", lifespan=lifespan)

_raw_origins = os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
_allowed_origins = [origin.strip() for origin in _raw_origins.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_owasp_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


app.include_router(auth_router)
app.include_router(audit_router)
protected_routes = {"dependencies": [Depends(get_current_user)]}
app.include_router(suppliers_router, **protected_routes)
app.include_router(components_router, **protected_routes)
app.include_router(sbom_router, **protected_routes)
app.include_router(vulnerabilities_router, **protected_routes)
app.include_router(hbom_router, **protected_routes)
app.include_router(evidence_router, **protected_routes)
app.include_router(dual_risk_router, **protected_routes)
app.include_router(vex_router, **protected_routes)
app.include_router(threat_feeds_router, **protected_routes)
app.include_router(monitoring_router, **protected_routes)
app.include_router(certificates_router, **protected_routes)


@app.exception_handler(ResourceNotFound)
@app.exception_handler(InvalidAssociationReference)
async def handle_not_found(
    _request: Request,
    exc: ResourceNotFound | InvalidAssociationReference,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": str(exc)},
    )


@app.exception_handler(ResourceConflict)
async def handle_conflict(_request: Request, exc: ResourceConflict) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": exc.detail},
    )


@app.exception_handler(InvalidResourceInput)
async def handle_invalid_resource_input(
    _request: Request,
    exc: InvalidResourceInput,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.detail},
    )


@app.exception_handler(SQLAlchemyError)
async def handle_database_error(
    _request: Request,
    exc: SQLAlchemyError,
) -> JSONResponse:
    logger.error("Database operation failed: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database operation failed"},
    )


@app.get("/")
def root() -> dict[str, str]:
    return {
        "message": "Welcome to SupplyChain Sentinel: TrustVerify. Visit /docs for the API documentation."
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "TrustVerify API"}


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "ok", "service": "TrustVerify API"}


@app.get("/health/ready")
def health_ready(db: Session = Depends(get_db)) -> dict[str, str]:
    try:
        db.execute(text("SELECT 1")).scalar_one()
    except SQLAlchemyError as exc:
        logger.exception("Database readiness check failed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable",
        ) from exc

    return {"status": "ok", "database": "connected"}
