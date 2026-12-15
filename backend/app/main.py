"""FastAPI application factory, middleware, lifespan, and routers."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.findings import router as findings_router
from app.api.fixes import router as fixes_router
from app.api.health import _cached_analyzer_versions
from app.api.health import router as health_router
from app.api.reports import router as reports_router
from app.api.samples import router as samples_router
from app.api.scans import router as scans_router
from app.config import get_settings
from app.core.errors import (
    AppError,
    app_error_handler,
    http_exception_handler,
    unhandled_exception_handler,
    validation_error_handler,
)
from app.core.logging import configure_logging
from app.core.middleware import BodySizeLimitMiddleware, SecurityAndCsrfMiddleware
from app.core.rate_limit import limiter, rate_limit_exceeded_handler
from app.db.session import get_session_factory, init_db
from app.repositories.sql import SqlReportRepository, SqlScanRepository
from app.services.retention import run_retention_cleanup


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize DB tables, warm analyzer version cache, and purge expired scans."""
    configure_logging()
    init_db()
    settings = get_settings()
    _cached_analyzer_versions(settings.enable_semgrep)
    session = get_session_factory()()
    try:
        run_retention_cleanup(SqlScanRepository(session), SqlReportRepository(session))
    finally:
        session.close()
    yield


def create_app() -> FastAPI:
    """Create and configure the TrustPatch FastAPI application."""
    settings = get_settings()
    docs_url = None if settings.app_env == "production" else "/docs"
    openapi_url = None if settings.app_env == "production" else "/openapi.json"

    application = FastAPI(
        title="TrustPatch API",
        version=settings.app_version,
        docs_url=docs_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )

    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
    application.add_exception_handler(AppError, app_error_handler)
    application.add_exception_handler(HTTPException, http_exception_handler)
    application.add_exception_handler(RequestValidationError, validation_error_handler)
    application.add_exception_handler(Exception, unhandled_exception_handler)

    application.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)
    application.add_middleware(SecurityAndCsrfMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With"],
    )

    application.include_router(health_router, prefix="/api")
    application.include_router(auth_router, prefix="/api")
    application.include_router(scans_router, prefix="/api")
    application.include_router(findings_router, prefix="/api")
    application.include_router(fixes_router, prefix="/api")
    application.include_router(samples_router, prefix="/api")
    application.include_router(reports_router, prefix="/api")
    application.include_router(audit_router, prefix="/api")

    @application.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    async def root_status() -> dict[str, str]:
        return {"service": "TrustPatch API", "status": "ok"}

    return application


app = create_app()
