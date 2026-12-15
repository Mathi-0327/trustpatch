"""Unified application error types and HTTP error contract (docs/03 §7)."""

from typing import Any

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class AppError(Exception):
    """Domain/service error mapped cleanly to structured JSON HTTP response."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
    ) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def error_payload(code: str, message: str, request_id: str) -> dict[str, Any]:
    """Return the canonical error JSON envelope."""
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id,
        }
    }


def _get_request_id(request: Request) -> str:
    req_id = getattr(request.state, "request_id", None)
    return str(req_id) if req_id else "unknown"


async def app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle AppError without leaking internals."""
    assert isinstance(exc, AppError)
    return JSONResponse(
        status_code=exc.status_code,
        content=error_payload(exc.code, exc.message, _get_request_id(request)),
    )


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle FastAPI HTTPException using standard envelope."""
    assert isinstance(exc, HTTPException)
    detail = exc.detail if isinstance(exc.detail, str) else "Request failed"
    code_map = {
        400: "BAD_REQUEST",
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        409: "CONFLICT",
        413: "PAYLOAD_TOO_LARGE",
        415: "UNSUPPORTED_MEDIA_TYPE",
        422: "VALIDATION_ERROR",
        429: "RATE_LIMITED",
    }
    return JSONResponse(
        status_code=exc.status_code,
        content=error_payload(
            code_map.get(exc.status_code, "HTTP_ERROR"),
            detail,
            _get_request_id(request),
        ),
    )


async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle Pydantic / FastAPI request validation errors."""
    assert isinstance(exc, RequestValidationError)
    errors = exc.errors()
    first_msg = "Validation failed"
    if errors:
        loc = ".".join(str(part) for part in errors[0].get("loc", []))
        msg = str(errors[0].get("msg", "invalid input"))
        first_msg = f"{loc}: {msg}" if loc else msg
    return JSONResponse(
        status_code=422,
        content=error_payload("VALIDATION_ERROR", first_msg, _get_request_id(request)),
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch-all handler returning generic error without stack trace or file paths."""
    _ = exc
    return JSONResponse(
        status_code=500,
        content=error_payload(
            "INTERNAL_ERROR",
            "An unexpected error occurred",
            _get_request_id(request),
        ),
    )
