"""Repository ABCs and storage-agnostic record types (docs/03 & docs/06)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class UserRecord:
    """Stored user account record."""

    id: str
    email: str
    password_hash: str
    created_at: datetime
    failed_logins: int = 0
    locked_until: datetime | None = None


@dataclass(slots=True)
class ScanRecord:
    """Stored scan record."""

    id: str
    user_id: str
    filename: str
    language: str
    code_text: str
    patched_code_text: str
    code_sha256: str
    patched_sha256: str
    status: str
    stage: str
    summary_json: str
    analyzers_json: str
    warnings_json: str
    ai_explained_count: int
    created_at: datetime
    expires_at: datetime


@dataclass(slots=True)
class FindingRecord:
    """Stored finding record."""

    id: str
    scan_id: str
    rule_id: str
    source_tool: str
    cwe: str
    owasp: str
    severity: str
    confidence: str
    file: str
    line: int
    end_line: int
    snippet: str
    language: str
    status: str
    title: str
    needs_review: bool
    fingerprint: str
    enclosing_function: str
    explanation_json: str | None
    impact_json: str | None
    created_at: datetime


@dataclass(slots=True)
class FixRecord:
    """Stored fix record."""

    id: str
    finding_id: str
    diff: str
    reasoning_json: str
    source: str
    status: str
    checks_json: str
    created_at: datetime
    approved_at: datetime | None = None


@dataclass(slots=True)
class VerificationRecord:
    """Stored verification proof record."""

    id: str
    finding_id: str
    fix_id: str
    verdict: str
    resolved_json: str
    still_open_json: str
    new_findings_json: str
    patch_checks_json: str
    sha_before: str
    sha_after: str
    analyzers_json: str
    created_at: datetime


@dataclass(slots=True)
class ReportRecord:
    """Stored report artifact record."""

    id: str
    scan_id: str
    format: str
    path: str
    sha256: str
    created_at: datetime


@dataclass(slots=True)
class AuditRecord:
    """Stored append-only audit log record."""

    id: str
    user_id: str | None
    event: str
    detail_json: str
    ip_hash: str
    created_at: datetime


@dataclass(slots=True)
class PasswordResetTokenRecord:
    """Stored single-use hashed password reset token."""

    id: str
    user_id: str
    token_hash: str
    expires_at: datetime
    used_at: datetime | None
    created_at: datetime


class UserRepository(ABC):
    """User storage interface."""

    @abstractmethod
    def create(self, user: UserRecord) -> UserRecord: ...

    @abstractmethod
    def get_by_email(self, email: str) -> UserRecord | None: ...

    @abstractmethod
    def get_by_id(self, user_id: str) -> UserRecord | None: ...

    @abstractmethod
    def update_login_state(
        self,
        user_id: str,
        failed_logins: int,
        locked_until: datetime | None,
    ) -> None: ...

    @abstractmethod
    def update_password(self, user_id: str, password_hash: str) -> None: ...


class ScanRepository(ABC):
    """Scan storage interface (all reads scoped by user_id to prevent IDOR)."""

    @abstractmethod
    def create(self, scan: ScanRecord) -> ScanRecord: ...

    @abstractmethod
    def get(self, user_id: str, scan_id: str) -> ScanRecord | None: ...

    @abstractmethod
    def list_for_user(self, user_id: str, limit: int = 20, offset: int = 0) -> list[ScanRecord]: ...

    @abstractmethod
    def update_status(
        self,
        scan_id: str,
        status: str,
        stage: str,
        summary_json: str | None = None,
        analyzers_json: str | None = None,
        warnings_json: str | None = None,
        ai_explained_count: int | None = None,
    ) -> None: ...

    @abstractmethod
    def save_patched(self, scan_id: str, patched_code_text: str, patched_sha256: str) -> None: ...

    @abstractmethod
    def update_summary(self, scan_id: str, summary_json: str) -> None: ...

    @abstractmethod
    def delete(self, user_id: str, scan_id: str) -> bool: ...

    @abstractmethod
    def delete_expired(self, now: datetime) -> list[str]: ...

    @abstractmethod
    def fail_stale_scans(self, cutoff: datetime) -> int: ...


class FindingRepository(ABC):
    """Finding storage interface (IDOR-safe via scan user_id check)."""

    @abstractmethod
    def bulk_create(self, findings: list[FindingRecord]) -> None: ...

    @abstractmethod
    def list_for_scan(
        self,
        user_id: str,
        scan_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[FindingRecord]: ...

    @abstractmethod
    def get(self, user_id: str, finding_id: str) -> FindingRecord | None: ...

    @abstractmethod
    def update_status(self, finding_id: str, status: str) -> None: ...

    @abstractmethod
    def bulk_update_status(self, finding_ids: list[str], status: str) -> None: ...

    @abstractmethod
    def save_explanation_and_impact(
        self,
        finding_id: str,
        explanation_json: str,
        impact_json: str,
    ) -> None: ...


class FixRepository(ABC):
    """Fix proposal storage interface."""

    @abstractmethod
    def create(self, fix: FixRecord) -> FixRecord: ...

    @abstractmethod
    def bulk_create(self, fixes: list[FixRecord]) -> None: ...

    @abstractmethod
    def get_latest_for_finding(self, finding_id: str) -> FixRecord | None: ...

    @abstractmethod
    def list_latest_for_scan(self, scan_id: str) -> dict[str, FixRecord]: ...

    @abstractmethod
    def set_status(
        self,
        fix_id: str,
        status: str,
        approved_at: datetime | None = None,
    ) -> None: ...

    @abstractmethod
    def bulk_set_status(
        self,
        fix_ids: list[str],
        status: str,
        approved_at: datetime | None = None,
    ) -> None: ...


class VerificationRepository(ABC):
    """Verification proof storage interface."""

    @abstractmethod
    def create(self, ver: VerificationRecord) -> VerificationRecord: ...

    @abstractmethod
    def bulk_create(self, verifications: list[VerificationRecord]) -> None: ...

    @abstractmethod
    def latest_for_finding(self, finding_id: str) -> VerificationRecord | None: ...

    @abstractmethod
    def list_latest_for_scan(self, scan_id: str) -> dict[str, VerificationRecord]: ...


class ReportRepository(ABC):
    """Report metadata storage interface (IDOR-safe)."""

    @abstractmethod
    def create(self, report: ReportRecord) -> ReportRecord: ...

    @abstractmethod
    def get(self, user_id: str, report_id: str) -> ReportRecord | None: ...

    @abstractmethod
    def list_paths_for_scans(self, scan_ids: list[str]) -> list[str]: ...


class AuditRepository(ABC):
    """Append-only audit log interface (no update or delete)."""

    @abstractmethod
    def append(self, record: AuditRecord) -> AuditRecord: ...

    @abstractmethod
    def list_own(self, user_id: str, limit: int = 50) -> list[AuditRecord]: ...


class PasswordResetRepository(ABC):
    """Password reset token storage interface."""

    @abstractmethod
    def create(self, record: PasswordResetTokenRecord) -> PasswordResetTokenRecord: ...

    @abstractmethod
    def get_active_by_hash(
        self, token_hash: str, now: datetime
    ) -> PasswordResetTokenRecord | None: ...

    @abstractmethod
    def mark_used(self, token_id: str, used_at: datetime) -> None: ...

    @abstractmethod
    def invalidate_for_user(self, user_id: str, used_at: datetime) -> None: ...
