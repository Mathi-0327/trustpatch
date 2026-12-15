"""ASGI/HTTP security middleware: body size limit, CSRF header check, security headers."""

import json
import uuid

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.config import get_settings
from app.core.errors import error_payload

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'none'"
)


class BodySizeLimitMiddleware:
    """Pure ASGI middleware rejecting requests larger than max_request_bytes before parsing."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_len = headers.get(b"content-length")
        if content_len is not None:
            try:
                if int(content_len.decode("ascii")) > self.max_bytes:
                    await self._send_413(send)
                    return
            except ValueError:
                pass

        received = 0
        exceeded = False

        async def _limited_receive() -> Message:
            nonlocal received, exceeded
            msg = await receive()
            if msg["type"] == "http.request":
                body = msg.get("body", b"")
                received += len(body)
                if received > self.max_bytes:
                    exceeded = True
                    raise _PayloadTooLargeSignal()
            return msg

        try:
            await self.app(scope, _limited_receive, send)
        except _PayloadTooLargeSignal:
            await self._send_413(send)

    async def _send_413(self, send: Send) -> None:
        body = json.dumps(
            error_payload(
                "PAYLOAD_TOO_LARGE",
                f"Request body exceeds maximum of {self.max_bytes} bytes",
                "size-guard",
            )
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class _PayloadTooLargeSignal(Exception):
    """Internal control-flow exception for streaming body limit."""


class SecurityAndCsrfMiddleware(BaseHTTPMiddleware):
    """Attach request_id + security headers and enforce X-Requested-With CSRF check."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        settings = get_settings()
        req_id = str(uuid.uuid4())
        request.state.request_id = req_id

        if request.url.path.startswith("/api/") and request.method in _STATE_CHANGING_METHODS:
            csrf_hdr = request.headers.get("X-Requested-With", "")
            if csrf_hdr != "TrustPatch":
                resp: Response = JSONResponse(
                    status_code=403,
                    content=error_payload(
                        "CSRF_FAILED",
                        "Missing or invalid X-Requested-With header",
                        req_id,
                    ),
                )
                self._apply_headers(resp, req_id, request.url.path, settings.app_env)
                return resp

        response = await call_next(request)
        self._apply_headers(response, req_id, request.url.path, settings.app_env)
        return response

    @staticmethod
    def _apply_headers(response: Response, req_id: str, path: str, app_env: str) -> None:
        response.headers["X-Request-ID"] = req_id
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if app_env == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
