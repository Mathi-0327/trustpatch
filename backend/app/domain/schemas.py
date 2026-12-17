"""Strict Pydantic v2 API request/response schemas (docs/05_API_SPEC.md)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.domain.enums import (
    Confidence,
    FindingStatus,
    FixStatus,
    ScanStatus,
    Severity,
    Source,
    Verdict,
)


class StrictBaseModel(BaseModel):
    """Base schema forbidding unexpected request fields."""

    model_config = ConfigDict(extra="forbid")


# ---- Auth ----
class RegisterRequest(StrictBaseModel):
    """User registration payload."""

    email: EmailStr
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(StrictBaseModel):
    """User login payload."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    """Safe user representation without password_hash."""

    id: str
    email: str


class AuthProvidersOut(BaseModel):
    """Public auth provider capabilities for the sign-in screen."""

    google_enabled: bool
    email_delivery_mode: Literal["resend", "brevo", "smtp", "dev"]


class ForgotPasswordRequest(StrictBaseModel):
    """Forgot-password email request payload."""

    email: EmailStr


class ForgotPasswordResponse(BaseModel):
    """Anti-enumeration forgot-password acknowledgement (dev link only outside production)."""

    message: str
    dev_reset_url: str | None = None


class ResetPasswordRequest(StrictBaseModel):
    """Single-use password reset completion payload."""

    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)


class MessageResponse(BaseModel):
    """Generic status message response."""

    message: str


# ---- Scans ----
class ScanOptions(StrictBaseModel):
    """Scan options."""

    use_ai: bool = True


class CreateScanRequest(StrictBaseModel):
    """Payload to create a scan."""

    filename: str = Field(default="submission.py", max_length=255)
    language: str = Field(default="auto", max_length=32)
    code: str
    options: ScanOptions = Field(default_factory=ScanOptions)


class CreateScanResponse(BaseModel):
    """202 response for scan creation."""

    id: str
    status: ScanStatus


class BatchScanFileItem(StrictBaseModel):
    """Single file item inside a batch scan request."""

    filename: str = Field(default="submission.py", max_length=255)
    language: str = Field(default="auto", max_length=32)
    code: str


class BatchCreateScanRequest(StrictBaseModel):
    """Payload to enqueue multiple files from a folder or archive."""

    files: list[BatchScanFileItem] = Field(min_length=1, max_length=25)
    options: ScanOptions = Field(default_factory=ScanOptions)


class BatchScanCreatedItem(BaseModel):
    """Per-file result from batch scan creation."""

    index: int
    id: str
    filename: str
    status: ScanStatus


class BatchCreateScanResponse(BaseModel):
    """202 response for batch scan creation."""

    created: list[BatchScanCreatedItem]


class ScanSummary(BaseModel):
    """Aggregate counts for a scan."""

    total: int = 0
    by_severity: dict[str, int] = Field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    resolved: int = 0
    open: int = 0


class AnalyzerRunOut(BaseModel):
    """Execution metadata for a single analyzer."""

    name: str
    version: str
    ok: bool
    findings: int
    ms: int


class ScanOut(BaseModel):
    """Full scan status & summary."""

    id: str
    status: ScanStatus
    stage: str
    filename: str
    language: str
    code_sha256: str
    patched_sha256: str | None = None
    created_at: datetime
    summary: ScanSummary
    analyzers: list[AnalyzerRunOut]
    warnings: list[str]
    ai_explained_count: int = 0
    ai_total_count: int = 0


class ScanListItem(BaseModel):
    """Compact scan row for history."""

    id: str
    status: ScanStatus
    filename: str
    language: str
    created_at: datetime
    summary: ScanSummary


class ScanCodeOut(BaseModel):
    """Source or patched code payload."""

    code: str


class LiveDiagnosticOut(BaseModel):
    """Lightweight diagnostic emitted by live editor checking (POST /api/check)."""

    line: int
    end_line: int
    severity: Severity
    rule_id: str
    cwe: str
    title: str
    category: str


class LiveCheckResponse(BaseModel):
    """Live syntax, bracket, typo, and static pattern diagnostics."""

    language: str
    error_count: int
    security_count: int
    diagnostics: list[LiveDiagnosticOut]


# ---- Findings, Explanations, Fixes, Verifications ----
class ExplanationOut(BaseModel):
    """Plain-language explanation for a finding."""

    what: str
    why_it_matters: str
    how_exploited: str
    how_to_fix: str
    source: Source


class ImpactOut(BaseModel):
    """Human-impact summary."""

    who_is_affected: list[str]
    level: str
    story: str


class FixOut(BaseModel):
    """Proposed or applied fix."""

    id: str
    diff: str
    reasoning: list[str]
    source: Source
    status: FixStatus


class PatchChecksOut(BaseModel):
    """Safety checks performed on a patch."""

    applies_cleanly: bool
    parses: bool
    changed_line_ratio: float


class VerificationFindingRef(BaseModel):
    """Reference to a resolved or still-open finding."""

    finding_id: str


class NewFindingOut(BaseModel):
    """Summary of a new issue introduced by a patch."""

    rule_id: str
    line: int
    severity: Severity
    title: str


class VerificationOut(BaseModel):
    """Result of re-scanning a patched copy."""

    finding_id: str
    verdict: Verdict
    resolved: list[VerificationFindingRef]
    still_open: list[VerificationFindingRef]
    new_findings: list[NewFindingOut]
    patch_checks: PatchChecksOut
    code_sha256_before: str
    code_sha256_after: str
    analyzers: list[AnalyzerRunOut]


class FindingOut(BaseModel):
    """Normalised finding with explanation, impact, fix, and verification."""

    id: str
    scan_id: str
    rule_id: str
    source_tool: str
    cwe: str
    owasp: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    end_line: int
    snippet: str
    language: str
    status: FindingStatus
    title: str
    needs_review: bool = False
    explanation: ExplanationOut | None = None
    impact: ImpactOut | None = None
    fix: FixOut | None = None
    verification: VerificationOut | None = None


class ApproveCustomPatchRequest(StrictBaseModel):
    """Optional override diff for demoing bad-patch verification catch."""

    diff: str | None = Field(default=None, max_length=50_000)


class ApproveAllResponse(BaseModel):
    """Result of approve-all across proposed fixes in a scan."""

    applied_count: int
    resolved_count: int
    failed_count: int
    results: list[VerificationOut]


# ---- Reports & Samples & Audit ----
class CreateReportRequest(StrictBaseModel):
    """Request to generate a report."""

    format: Literal["html", "pdf", "json"]


class CreateReportResponse(BaseModel):
    """Report metadata returned on creation."""

    id: str
    format: Literal["html", "pdf", "json"]
    download_url: str


class SampleInfoOut(BaseModel):
    """Sample metadata."""

    id: str
    name: str
    language: str


class SampleCodeOut(BaseModel):
    """Sample source code."""

    id: str
    name: str
    language: str
    code: str


class AuditEventOut(BaseModel):
    """Audit log entry."""

    id: str
    event: str
    detail: dict[str, object]
    created_at: datetime
