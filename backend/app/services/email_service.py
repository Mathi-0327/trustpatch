"""Email delivery service for password reset links (Resend, SMTP, or offline dev fallback)."""

import html
import smtplib
import ssl
from email.message import EmailMessage

import httpx

from app.config import get_settings
from app.core.logging import get_logger

logger = get_logger("trustpatch.email")


async def send_password_reset_email(to_email: str, reset_url: str) -> str:
    """Send password reset email via Resend or SMTP; return active mode ('resend'|'smtp'|'dev')."""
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
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {settings.resend_api_key.strip()}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": settings.email_from,
                    "to": [to_email],
                    "subject": subject,
                    "text": body_text,
                    "html": body_html,
                },
            )
            resp.raise_for_status()
        logger.info("password_reset_email_sent", extra={"extra_fields": {"provider": "resend"}})
        return "resend"

    if mode == "smtp":
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.email_from
        msg["To"] = to_email
        msg.set_content(body_text)
        msg.add_alternative(body_html, subtype="html")

        ctx = ssl.create_default_context()
        with smtplib.SMTP(settings.smtp_host.strip(), settings.smtp_port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            if settings.smtp_user.strip():
                server.login(settings.smtp_user.strip(), settings.smtp_password)
            server.send_message(msg)
        logger.info("password_reset_email_sent", extra={"extra_fields": {"provider": "smtp"}})
        return "smtp"

    if settings.app_env == "production":
        logger.warning(
            "password_reset_email_unconfigured",
            extra={"extra_fields": {"hint": "Configure RESEND_API_KEY or SMTP_HOST"}},
        )
    else:
        logger.info("password_reset_dev_mode", extra={"extra_fields": {"to": to_email}})
    return "dev"
