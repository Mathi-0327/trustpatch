"""Pre-bundled samples and supported language endpoints."""

from fastapi import APIRouter

from app.analyzers.languages import SUPPORTED_LANGUAGES
from app.config import get_settings
from app.core.errors import AppError
from app.domain.schemas import SampleCodeOut, SampleInfoOut

router = APIRouter(tags=["samples"])

_SAMPLE_ALLOWLIST: dict[str, tuple[str, str, str]] = {
    "vuln_app": ("Vulnerable Flask app (Python)", "python", "vuln_app.py"),
    "safe_app": ("Hardened Flask app (Python)", "python", "safe_app.py"),
    "vuln_api": ("Vulnerable Node API (JavaScript)", "javascript", "vuln_api.js"),
    "vuln_server": ("Vulnerable HTTP Service (Go)", "go", "vuln_server.go"),
    "vuln_legacy": ("Vulnerable Buffer Handler (C)", "c", "vuln_legacy.c"),
}


@router.get("/languages")
async def list_languages() -> list[dict[str, object]]:
    """Return supported programming languages for the workspace language picker."""
    return [
        {
            "id": spec.id,
            "label": spec.label,
            "default_ext": spec.default_ext,
            "extensions": list(spec.extensions),
            "monaco_id": spec.monaco_id,
        }
        for spec in SUPPORTED_LANGUAGES.values()
    ]


@router.get("/samples", response_model=list[SampleInfoOut])
async def list_samples() -> list[SampleInfoOut]:
    """Return available pre-bundled demo samples."""
    return [
        SampleInfoOut(id=sid, name=name, language=lang)
        for sid, (name, lang, _) in _SAMPLE_ALLOWLIST.items()
    ]


@router.get("/samples/{sample_id}", response_model=SampleCodeOut)
async def get_sample(sample_id: str) -> SampleCodeOut:
    """Return sample source code by allow-listed ID."""
    meta = _SAMPLE_ALLOWLIST.get(sample_id)
    if meta is None:
        raise AppError("NOT_FOUND", "Sample not found", 404)
    name, lang, filename = meta
    path = get_settings().samples_dir / filename
    if not path.exists():
        raise AppError("NOT_FOUND", "Sample file missing", 404)
    return SampleCodeOut(
        id=sample_id,
        name=name,
        language=lang,
        code=path.read_text(encoding="utf-8"),
    )
