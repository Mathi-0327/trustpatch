"""In-memory repository implementations for fast isolated unit/integration tests."""

from dataclasses import dataclass, field
from datetime import datetime

from app.repositories.base import (
    AuditRecord,
    AuditRepository,
    FindingRecord,
    FindingRepository,
    FixRecord,
    FixRepository,
    PasswordResetRepository,
    PasswordResetTokenRecord,
    ReportRecord,
    ReportRepository,
    ScanRecord,
    ScanRepository,
    UserRecord,
    UserRepository,
    VerificationRecord,
    VerificationRepository,
)


@dataclass
class MemoryStore:
    """Shared in-memory storage backing test repositories."""

    users: dict[str, UserRecord] = field(default_factory=dict)
    scans: dict[str, ScanRecord] = field(default_factory=dict)
    findings: dict[str, FindingRecord] = field(default_factory=dict)
    fixes: dict[str, FixRecord] = field(default_factory=dict)
    verifications: dict[str, VerificationRecord] = field(default_factory=dict)
    reports: dict[str, ReportRecord] = field(default_factory=dict)
    audit_logs: list[AuditRecord] = field(default_factory=list)
    password_resets: dict[str, PasswordResetTokenRecord] = field(default_factory=dict)


class InMemoryUserRepository(UserRepository):
    """In-memory UserRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, user: UserRecord) -> UserRecord:
        self.store.users[user.id] = user
        return user

    def get_by_email(self, email: str) -> UserRecord | None:
        return next((u for u in self.store.users.values() if u.email == email), None)

    def get_by_id(self, user_id: str) -> UserRecord | None:
        return self.store.users.get(user_id)

    def update_login_state(
        self,
        user_id: str,
        failed_logins: int,
        locked_until: datetime | None,
    ) -> None:
        if user_id in self.store.users:
            self.store.users[user_id].failed_logins = failed_logins
            self.store.users[user_id].locked_until = locked_until

    def update_password(self, user_id: str, password_hash: str) -> None:
        if user_id in self.store.users:
            self.store.users[user_id].password_hash = password_hash
            self.store.users[user_id].failed_logins = 0
            self.store.users[user_id].locked_until = None


class InMemoryScanRepository(ScanRepository):
    """In-memory ScanRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, scan: ScanRecord) -> ScanRecord:
        self.store.scans[scan.id] = scan
        return scan

    def get(self, user_id: str, scan_id: str) -> ScanRecord | None:
        scan = self.store.scans.get(scan_id)
        return scan if scan and scan.user_id == user_id else None

    def list_for_user(self, user_id: str, limit: int = 20, offset: int = 0) -> list[ScanRecord]:
        items = sorted(
            (s for s in self.store.scans.values() if s.user_id == user_id),
            key=lambda s: s.created_at,
            reverse=True,
        )
        return items[offset : offset + limit]

    def update_status(
        self,
        scan_id: str,
        status: str,
        stage: str,
        summary_json: str | None = None,
        analyzers_json: str | None = None,
        warnings_json: str | None = None,
        ai_explained_count: int | None = None,
    ) -> None:
        scan = self.store.scans.get(scan_id)
        if not scan:
            return
        scan.status = status
        scan.stage = stage
        if summary_json is not None:
            scan.summary_json = summary_json
        if analyzers_json is not None:
            scan.analyzers_json = analyzers_json
        if warnings_json is not None:
            scan.warnings_json = warnings_json
        if ai_explained_count is not None:
            scan.ai_explained_count = ai_explained_count

    def save_patched(self, scan_id: str, patched_code_text: str, patched_sha256: str) -> None:
        scan = self.store.scans.get(scan_id)
        if scan:
            scan.patched_code_text = patched_code_text
            scan.patched_sha256 = patched_sha256

    def update_summary(self, scan_id: str, summary_json: str) -> None:
        scan = self.store.scans.get(scan_id)
        if scan:
            scan.summary_json = summary_json

    def delete(self, user_id: str, scan_id: str) -> bool:
        scan = self.store.scans.get(scan_id)
        if not scan or scan.user_id != user_id:
            return False
        del self.store.scans[scan_id]
        to_del = [fid for fid, f in self.store.findings.items() if f.scan_id == scan_id]
        for fid in to_del:
            del self.store.findings[fid]
        return True

    def delete_expired(self, now: datetime) -> list[str]:
        expired = [sid for sid, s in self.store.scans.items() if s.expires_at < now]
        for sid in expired:
            del self.store.scans[sid]
        return expired

    def fail_stale_scans(self, cutoff: datetime) -> int:
        count = 0
        for s in self.store.scans.values():
            if s.status in {"queued", "running"} and s.created_at < cutoff:
                s.status = "failed"
                s.stage = "failed"
                s.warnings_json = '["Scan interrupted before completion; please re-run"]'
                count += 1
        return count


class InMemoryFindingRepository(FindingRepository):
    """In-memory FindingRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def bulk_create(self, findings: list[FindingRecord]) -> None:
        for f in findings:
            self.store.findings[f.id] = f

    def list_for_scan(
        self,
        user_id: str,
        scan_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[FindingRecord]:
        scan = self.store.scans.get(scan_id)
        if not scan or scan.user_id != user_id:
            return []
        res = [
            f
            for f in self.store.findings.values()
            if f.scan_id == scan_id
            and (severity is None or f.severity == severity)
            and (status is None or f.status == status)
        ]
        res.sort(key=lambda f: f.line)
        return res

    def get(self, user_id: str, finding_id: str) -> FindingRecord | None:
        f = self.store.findings.get(finding_id)
        if not f:
            return None
        scan = self.store.scans.get(f.scan_id)
        return f if scan and scan.user_id == user_id else None

    def update_status(self, finding_id: str, status: str) -> None:
        if finding_id in self.store.findings:
            self.store.findings[finding_id].status = status

    def bulk_update_status(self, finding_ids: list[str], status: str) -> None:
        for finding_id in finding_ids:
            if finding_id in self.store.findings:
                self.store.findings[finding_id].status = status

    def save_explanation_and_impact(
        self,
        finding_id: str,
        explanation_json: str,
        impact_json: str,
    ) -> None:
        if finding_id in self.store.findings:
            self.store.findings[finding_id].explanation_json = explanation_json
            self.store.findings[finding_id].impact_json = impact_json


class InMemoryFixRepository(FixRepository):
    """In-memory FixRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, fix: FixRecord) -> FixRecord:
        self.store.fixes[fix.id] = fix
        return fix

    def bulk_create(self, fixes: list[FixRecord]) -> None:
        for fix in fixes:
            self.store.fixes[fix.id] = fix

    def get_latest_for_finding(self, finding_id: str) -> FixRecord | None:
        matches = [f for f in self.store.fixes.values() if f.finding_id == finding_id]
        if not matches:
            return None
        return max(matches, key=lambda f: f.created_at)

    def list_latest_for_scan(self, scan_id: str) -> dict[str, FixRecord]:
        finding_ids = {f.id for f in self.store.findings.values() if f.scan_id == scan_id}
        latest: dict[str, FixRecord] = {}
        for fix in self.store.fixes.values():
            if fix.finding_id in finding_ids:
                prev = latest.get(fix.finding_id)
                if prev is None or fix.created_at > prev.created_at:
                    latest[fix.finding_id] = fix
        return latest

    def set_status(
        self,
        fix_id: str,
        status: str,
        approved_at: datetime | None = None,
    ) -> None:
        if fix_id in self.store.fixes:
            self.store.fixes[fix_id].status = status
            if approved_at is not None:
                self.store.fixes[fix_id].approved_at = approved_at

    def bulk_set_status(
        self,
        fix_ids: list[str],
        status: str,
        approved_at: datetime | None = None,
    ) -> None:
        for fix_id in fix_ids:
            self.set_status(fix_id, status, approved_at=approved_at)


class InMemoryVerificationRepository(VerificationRepository):
    """In-memory VerificationRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, ver: VerificationRecord) -> VerificationRecord:
        self.store.verifications[ver.id] = ver
        return ver

    def bulk_create(self, verifications: list[VerificationRecord]) -> None:
        for ver in verifications:
            self.store.verifications[ver.id] = ver

    def latest_for_finding(self, finding_id: str) -> VerificationRecord | None:
        matches = [v for v in self.store.verifications.values() if v.finding_id == finding_id]
        if not matches:
            return None
        return max(matches, key=lambda v: v.created_at)

    def list_latest_for_scan(self, scan_id: str) -> dict[str, VerificationRecord]:
        finding_ids = {f.id for f in self.store.findings.values() if f.scan_id == scan_id}
        latest: dict[str, VerificationRecord] = {}
        for ver in self.store.verifications.values():
            if ver.finding_id in finding_ids:
                prev = latest.get(ver.finding_id)
                if prev is None or ver.created_at > prev.created_at:
                    latest[ver.finding_id] = ver
        return latest


class InMemoryReportRepository(ReportRepository):
    """In-memory ReportRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, report: ReportRecord) -> ReportRecord:
        self.store.reports[report.id] = report
        return report

    def get(self, user_id: str, report_id: str) -> ReportRecord | None:
        rep = self.store.reports.get(report_id)
        if not rep:
            return None
        scan = self.store.scans.get(rep.scan_id)
        return rep if scan and scan.user_id == user_id else None

    def list_paths_for_scans(self, scan_ids: list[str]) -> list[str]:
        sids = set(scan_ids)
        return [r.path for r in self.store.reports.values() if r.scan_id in sids]


class InMemoryAuditRepository(AuditRepository):
    """In-memory AuditRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def append(self, record: AuditRecord) -> AuditRecord:
        self.store.audit_logs.append(record)
        return record

    def list_own(self, user_id: str, limit: int = 50) -> list[AuditRecord]:
        items = [r for r in self.store.audit_logs if r.user_id == user_id]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items[:limit]


class InMemoryPasswordResetRepository(PasswordResetRepository):
    """In-memory PasswordResetRepository."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create(self, record: PasswordResetTokenRecord) -> PasswordResetTokenRecord:
        self.store.password_resets[record.id] = record
        return record

    def get_active_by_hash(
        self, token_hash: str, now: datetime
    ) -> PasswordResetTokenRecord | None:
        for rec in self.store.password_resets.values():
            if rec.token_hash == token_hash and rec.used_at is None and rec.expires_at > now:
                return rec
        return None

    def mark_used(self, token_id: str, used_at: datetime) -> None:
        rec = self.store.password_resets.get(token_id)
        if rec is not None:
            rec.used_at = used_at

    def invalidate_for_user(self, user_id: str, used_at: datetime) -> None:
        for rec in self.store.password_resets.values():
            if rec.user_id == user_id and rec.used_at is None:
                rec.used_at = used_at
