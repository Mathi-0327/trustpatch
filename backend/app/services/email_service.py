"""Email delivery service for password reset links (Resend, Brevo, SMTP, or offline dev)."""

import asyncio
import html
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Any

import httpx

from app.config import get_settings
from app.core.errors import AppError
from app.core.logging import get_logger

logger = get_logger("trustpatch.email")

_RESEND_SANDBOX_FROM = "TrustPatch <onboarding@resend.dev>"


def _resolve_resend_from(raw_from: str) -> str:
    """Avoid unverified .local placeholder sender when Resend API is enabled."""
    cleaned = raw_from.strip()
    if not cleaned or ".local" in cleaned.lower():
        logger.warning(
            "resend_sender_fallback",
            extra={"extra_fields": {"reason": "EMAIL_FROM uses unverified .local domain"}},
        )
        return _RESEND_SANDBOX_FROM
    return cleaned


def _resolve_brevo_sender(raw_from: str, fallback_email: str) -> dict[str, str]:
    """Parse sender name & verified email for Brevo's Single Sender API."""
    name, addr = parseaddr(raw_from.strip())
    if not addr or ".local" in addr.lower():
        addr = fallback_email.strip()
    if not addr or "@" not in addr or ".local" in addr.lower():
        raise AppError(
            "EMAIL_NOT_CONFIGURED",
            "Set EMAIL_FROM to your verified sender email (e.g. your Gmail address) for Brevo.",
            503,
        )
    return {"name": name or "TrustPatch", "email": addr}


async def _post_email_json(
    provider: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
) -> None:
    """Send an email via an HTTPS transactional API with structured error handling."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
    except httpx.HTTPError as exc:
        logger.warning(
            "password_reset_http_error",
            extra={"extra_fields": {"provider": provider, "error_type": type(exc).__name__}},
        )
        raise AppError(
            "EMAIL_DELIVERY_FAILED",
            "Could not reach the email delivery service. Please try again shortly.",
            502,
        ) from exc

    if resp.status_code < 400:
        logger.info("password_reset_email_sent", extra={"extra_fields": {"provider": provider}})
        return

    err_detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            err_detail = str(body.get("message") or body.get("name") or body.get("code") or "")[
                :160
            ]
    except ValueError:
        err_detail = ""

    logger.warning(
        "password_reset_provider_rejected",
        extra={
            "extra_fields": {
                "provider": provider,
                "status": resp.status_code,
                "detail": err_detail,
            }
        },
    )
    if resp.status_code in (400, 401, 403, 422):
        raise AppError(
            "EMAIL_DELIVERY_FAILED",
            "Password reset email could not be sent: check that your sender email and API key "
            "are verified in the email provider.",
            502,
        )
    raise AppError(
        "EMAIL_DELIVERY_FAILED",
        "Email delivery service failed to send the reset link. Please try again later.",
        502,
    )


def _send_smtp_sync(
    host: str,
    port: int,
    user: str,
    password: str,
    msg: EmailMessage,
) -> None:
    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=ctx) as server:
            if user:
                server.login(user, password)
            server.send_message(msg)
        return
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.ehlo()
        server.starttls(context=ctx)
        server.ehlo()
        if user:
            server.login(user, password)
        server.send_message(msg)


async def send_password_reset_email(to_email: str, reset_url: str) -> str:
    """Send password reset email via Resend, Brevo, or SMTP; return active mode."""
    settings = get_settings()
    mode = settings.email_delivery_mode

    subject = "Reset your TrustPatch password"
    body_text = (
        "You requested a password reset for your TrustPatch account.\n\n"
        f"Reset link (valid for {settings.password_reset_expire_minutes} minutes):\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can safely ignore this message."
    )
    safe_url = html.escape(reset_url, quote=True)
    body_html = (
        "<div style=\"font-family:Inter,Arial,sans-serif;max-width:520px;margin:0 auto;"
        "padding:24px;color:#141413;background:#ffffff;border:1px solid #e2e2dd;"
        "border-radius:10px\">"
        "<h2 style=\"margin:0 0 12px;font-size:18px\">Reset your TrustPatch password</h2>"
        "<p style=\"margin:0 0 16px;font-size:14px;color:#5c5c58;line-height:1.5\">"
        f"Click below to set a new password (expires in {settings.password_reset_expire_minutes} "
        "minutes):</p>"
        f"<p style=\"margin:0 0 20px\"><a href=\"{safe_url}\" style=\"display:inline-block;"
        "padding:10px 18px;background:#141413;color:#ffffff;text-decoration:none;border-radius:6px;"
        "font-size:14px;font-weight:600\">Reset Password</a></p>"
        "<p style=\"margin:0;font-size:12px;color:#82827c\">If you did not request this, "
        "you can safely ignore this email.</p>"
        "</div>"
    )

    if mode == "resend":
        await _post_email_json(
            "resend",
            "https://api.resend.com/emails",
            {
                "Authorization": f"Bearer {settings.resend_api_key.strip()}",
                "Content-Type": "application/json",
            },
            {
                "from": _resolve_resend_from(settings.email_from),
                "to": [to_email],
                "subject": subject,
                "text": body_text,
                "html": body_html,
            },
        )
        return "resend"

    if mode == "brevo":
        sender = _resolve_brevo_sender(settings.email_from, settings.smtp_user)
        await _post_email_json(
            "brevo",
            "https://api.brevo.com/v3/smtp/email",
            {
                "accept": "application/json",
                "content-type": "application/json",
                "api-key": settings.brevo_api_key.strip(),
            },
            {
                "sender": sender,
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": body_text,
                "htmlContent": body_html,
            },
        )
        return "brevo"

    if mode == "smtp":
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.email_from
        msg["To"] = to_email
        msg.set_content(body_text)
        msg.add_alternative(body_html, subtype="html")

        try:
            await asyncio.to_thread(
                _send_smtp_sync,
                settings.smtp_host.strip(),
                settings.smtp_port,
                settings.smtp_user.strip(),
                settings.smtp_password,
                msg,
            )
        except (smtplib.SMTPException, OSError, TimeoutError) as exc:
            logger.warning(
                "password_reset_smtp_error",
                extra={"extra_fields": {"error_type": type(exc).__name__}},
            )
            raise AppError(
                "EMAIL_DELIVERY_FAILED",
                "Unable to send password reset email via SMTP. Check mail server settings.",
                502,
            ) from exc

        logger.info("password_reset_email_sent", extra={"extra_fields": {"provider": "smtp"}})
        return "smtp"

    if settings.app_env == "production":
        logger.warning(
            "password_reset_email_unconfigured",
            extra={"extra_fields": {"hint": "Configure RESEND_API_KEY, BREVO_API_KEY, or SMTP"}},
        )
    else:
        logger.info("password_reset_dev_mode", extra={"extra_fields": {"to": to_email}})
    return "dev"
