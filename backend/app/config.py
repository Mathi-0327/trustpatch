"""Application configuration via pydantic-settings."""

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_DEV_VAL = "change-me-generate-with-openssl-rand-hex-32"


def _resolve_project_subdir(name: str) -> Path:
    """Resolve repo directories across local layout (parents[2]) and Docker (/app = parents[1])."""
    here = Path(__file__).resolve()
    for idx in (1, 2):
        if idx < len(here.parents):
            candidate = here.parents[idx] / name
            if candidate.exists():
                return candidate
    fallback_idx = 2 if len(here.parents) > 2 else len(here.parents) - 1
    return here.parents[fallback_idx] / name


_backend_dir = _resolve_project_subdir("backend")
_PROJECT_ROOT = (
    _backend_dir.parent if _backend_dir.exists() else Path(__file__).resolve().parents[1]
)


class Settings(BaseSettings):
    """Typed runtime configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(_PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: Literal["development", "test", "production"] = "development"
    app_version: str = "1.0.0"
    secret_key: str = _DEFAULT_DEV_VAL
    database_url: str = "sqlite:///./trustpatch.db"
    allowed_origins: str = "http://localhost:5173"
    max_code_bytes: int = 200_000
    max_request_bytes: int = 262_144
    rate_limit_scans_per_min: int = 20
    analyzer_timeout_seconds: int = 30
    retention_days: int = 0
    demo_retention_days: int = 7
    access_token_expire_minutes: int = 60
    cookie_samesite: Literal["strict", "lax", "none"] = "lax"

    llm_provider: Literal["none", "anthropic", "openai", "gemini"] = "none"
    llm_api_key: str = ""
    llm_model: str = ""
    llm_timeout_seconds: int = 30

    # ---- Google OAuth & Password Reset Email (optional) ----
    frontend_url: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = ""
    resend_api_key: str = ""
    brevo_api_key: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    email_from: str = "TrustPatch <noreply@trustpatch.local>"
    password_reset_expire_minutes: int = 30

    rules_dir: Path = Field(default_factory=lambda: _resolve_project_subdir("rules"))
    samples_dir: Path = Field(default_factory=lambda: _resolve_project_subdir("samples"))
    artifacts_dir: Path = Field(
        default_factory=lambda: _resolve_project_subdir("data") / "artifacts"
    )
    enable_semgrep: bool = Field(
        default_factory=lambda: os.environ.get("RENDER", "").lower() != "true"
    )
    prefer_fast_pdf: bool = Field(
        default_factory=lambda: os.environ.get("RENDER", "").lower() == "true"
    )

    @field_validator("secret_key")
    @classmethod
    def validate_secret_key(cls, value: str) -> str:
        """Ensure secret key is non-empty."""
        if not value or len(value) < 16:
            raise ValueError("SECRET_KEY must be at least 16 characters")
        return value

    def assert_production_safe(self) -> None:
        """Refuse to start in production with default or weak SECRET_KEY (doc 07 T12)."""
        if self.app_env == "production":
            if self.secret_key == _DEFAULT_DEV_VAL or len(self.secret_key) < 32:
                raise RuntimeError(
                    "Refusing to start in production with default or short SECRET_KEY"
                )

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins."""
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def google_oauth_enabled(self) -> bool:
        """Return True when Google OAuth client credentials are configured."""
        return bool(self.google_client_id.strip() and self.google_client_secret.strip())

    @property
    def email_delivery_mode(self) -> Literal["resend", "brevo", "smtp", "dev"]:
        """Return active password-reset email transport."""
        if self.resend_api_key.strip():
            return "resend"
        if self.brevo_api_key.strip():
            return "brevo"
        if self.smtp_host.strip():
            return "smtp"
        return "dev"

    @property
    def resolved_frontend_url(self) -> str:
        """Return primary frontend origin without trailing slash."""
        if self.frontend_url.strip():
            return self.frontend_url.strip().rstrip("/")
        origins = self.cors_origins_list
        if self.app_env == "production":
            prod_origin = next(
                (o for o in origins if "localhost" not in o and "127.0.0.1" not in o),
                None,
            )
            if prod_origin:
                return prod_origin.rstrip("/")
        return origins[0].rstrip("/") if origins else "http://localhost:5173"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    settings = Settings()
    settings.assert_production_safe()
    return settings
