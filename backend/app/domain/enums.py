"""Core domain enumerations matching docs/06_DATA_MODEL.md."""

from enum import StrEnum


class Severity(StrEnum):
    """Normalised vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class Confidence(StrEnum):
    """Analyzer confidence level."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanStatus(StrEnum):
    """Lifecycle status of a scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class FindingStatus(StrEnum):
    """Lifecycle status of a single finding."""

    DETECTED = "detected"
    EXPLAINED = "explained"
    FIX_PROPOSED = "fix_proposed"
    APPROVED = "approved"
    VERIFIED = "verified"
    STILL_OPEN = "still_open"
    FALSE_POSITIVE = "false_positive"


class FixStatus(StrEnum):
    """Lifecycle status of a proposed fix."""

    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    APPLIED = "applied"
    FAILED_VERIFICATION = "failed_verification"


class Verdict(StrEnum):
    """Verification outcome after applying a patch to a copy."""

    RESOLVED = "resolved"
    STILL_OPEN = "still_open"
    NEW_ISSUE_INTRODUCED = "new_issue_introduced"
    PATCH_REJECTED = "patch_rejected"


class Source(StrEnum):
    """Origin of an explanation or fix."""

    AI = "ai"
    TEMPLATE = "template"
