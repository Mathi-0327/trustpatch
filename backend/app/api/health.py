"""Health check endpoint."""

import shutil
import subprocess  # nosec B404 - fixed argv version probe only
import sys
from typing import Any

from fastapi import APIRouter
from sqlalchemy import text

from app.config import get_settings
from app.db.session import get_engine

router = APIRouter(tags=["health"])


def _probe_version(binary: str, args: list[str]) -> str | None:
    """Safely check an analyzer binary version without shell."""
    exe = shutil.which(binary)
    if not exe:
        return None
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed binary path & args
            [exe, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = (proc.stdout or proc.stderr).strip().splitlines()
        return out[0].strip() if out else "installed"
    except (OSError, subprocess.SubprocessError):
        return None


@router.get("/health")
async def health_check() -> dict[str, Any]:
    """Return service status, analyzer versions, and configured LLM provider."""
    settings = get_settings()
    bandit_ver = _probe_version("bandit", ["--version"])
    if not bandit_ver:
        # Try python -m bandit inside current venv
        try:
            proc = subprocess.run(  # noqa: S603  # nosec B603
                [sys.executable, "-m", "bandit", "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                lines = proc.stdout.strip().splitlines()
                bandit_ver = lines[0].strip() if lines else "installed"
        except (OSError, subprocess.SubprocessError):
            bandit_ver = None

    semgrep_ver = _probe_version("semgrep", ["--version"]) if settings.enable_semgrep else None
    db_status = "ok"
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    db_backend = "sqlite" if settings.database_url.startswith("sqlite") else "postgres"
    return {
        "status": "ok",
        "version": settings.app_version,
        "database": db_status,
        "database_backend": db_backend,
        "analyzers": {
            "bandit": bandit_ver or "unavailable",
            "semgrep": semgrep_ver or "unavailable",
            "ast": "1.0",
        },
        "llm_provider": settings.llm_provider,
    }
