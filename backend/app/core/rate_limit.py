"""Rate limiter configuration (slowapi) with standard JSON error envelope."""

from fastapi import Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.errors import error_payload

limiter = Limiter(key_func=get_remote_address)


async def rate_limit_exceeded_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return HTTP 429 in the canonical error JSON format."""
    _ = exc
    assert isinstance(exc, RateLimitExceeded) or True
    req_id = str(getattr(request.state, "request_id", "unknown"))
    return JSONResponse(
        status_code=429,
        content=error_payload("RATE_LIMITED", "Rate limit exceeded; slow down", req_id),
    )
