"""SQLAlchemy 2.0 implementations of all repository interfaces."""

from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.db.tables import (
    AuditLogRow,
    FindingRow,
    FixRow,
    PasswordResetTokenRow,
    ReportRow,
    ScanRow,
    UserRow,
    VerificationRow,
)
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


def _to_user(row: UserRow) -> UserRecord:
    return UserRecord(
        id=row.id,
        email=row.email,
        password_hash=row.password_hash,
        created_at=row.created_at,
        failed_logins=row.failed_logins,
        locked_until=row.locked_until,
    )


def _to_scan(row: ScanRow) -> ScanRecord:
    return ScanRecord(
        id=row.id,
        user_id=row.user_id,
        filename=row.filename,
        language=row.language,
        code_text=row.code_text,
        patched_code_text=row.patched_code_text,
        code_sha256=row.code_sha256,
        patched_sha256=row.patched_sha256,
        status=row.status,
        stage=row.stage,
        summary_json=row.summary_json,
        analyzers_json=row.analyzers_json,
        warnings_json=row.warnings_json,
        ai_explained_count=row.ai_explained_count,
        created_at=row.created_at,
        expires_at=row.expires_at,
    )


def _to_finding(row: FindingRow) -> FindingRecord:
    return FindingRecord(
        id=row.id,
        scan_id=row.scan_id,
        rule_id=row.rule_id,
        source_tool=row.source_tool,
        cwe=row.cwe,
        owasp=row.owasp,
        severity=row.severity,
        confidence=row.confidence,
        file=row.file,
        line=row.line,
        end_line=row.end_line,
        snippet=row.snippet,
        language=row.language,
        status=row.status,
        title=row.title,
        needs_review=row.needs_review,
        fingerprint=row.fingerprint,
        enclosing_function=row.enclosing_function,
        explanation_json=row.explanation_json,
        impact_json=row.impact_json,
        created_at=row.created_at,
    )


def _to_fix(row: FixRow) -> FixRecord:
    return FixRecord(
        id=row.id,
        finding_id=row.finding_id,
        diff=row.diff,
        reasoning_json=row.reasoning_json,
        source=row.source,
        status=row.status,
        checks_json=row.checks_json,
        created_at=row.created_at,
        approved_at=row.approved_at,
    )


def _to_ver(row: VerificationRow) -> VerificationRecord:
    return VerificationRecord(
        id=row.id,
        finding_id=row.finding_id,
        fix_id=row.fix_id,
        verdict=row.verdict,
        resolved_json=row.resolved_json,
        still_open_json=row.still_open_json,
        new_findings_json=row.new_findings_json,
        patch_checks_json=row.patch_checks_json,
        sha_before=row.sha_before,
        sha_after=row.sha_after,
        analyzers_json=row.analyzers_json,
        created_at=row.created_at,
    )


class SqlUserRepository(UserRepository):
    """SQLAlchemy UserRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, user: UserRecord) -> UserRecord:
        row = UserRow(
            id=user.id,
            email=user.email,
            password_hash=user.password_hash,
            created_at=user.created_at,
            failed_logins=user.failed_logins,
            locked_until=user.locked_until,
        )
        self.db.add(row)
        self.db.commit()
        return user

    def get_by_email(self, email: str) -> UserRecord | None:
        row = self.db.scalar(select(UserRow).where(UserRow.email == email))
        return _to_user(row) if row else None

    def get_by_id(self, user_id: str) -> UserRecord | None:
        row = self.db.get(UserRow, user_id)
        return _to_user(row) if row else None

    def update_login_state(
        self,
        user_id: str,
        failed_logins: int,
        locked_until: datetime | None,
    ) -> None:
        self.db.execute(
            update(UserRow)
            .where(UserRow.id == user_id)
            .values(failed_logins=failed_logins, locked_until=locked_until)
        )
        self.db.commit()

    def update_password(self, user_id: str, password_hash: str) -> None:
        self.db.execute(
            update(UserRow)
            .where(UserRow.id == user_id)
            .values(password_hash=password_hash, failed_logins=0, locked_until=None)
        )
        self.db.commit()


class SqlScanRepository(ScanRepository):
    """SQLAlchemy ScanRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, scan: ScanRecord) -> ScanRecord:
        row = ScanRow(
            id=scan.id,
            user_id=scan.user_id,
            filename=scan.filename,
            language=scan.language,
            code_text=scan.code_text,
            patched_code_text=scan.patched_code_text,
            code_sha256=scan.code_sha256,
            patched_sha256=scan.patched_sha256,
            status=scan.status,
            stage=scan.stage,
            summary_json=scan.summary_json,
            analyzers_json=scan.analyzers_json,
            warnings_json=scan.warnings_json,
            ai_explained_count=scan.ai_explained_count,
            created_at=scan.created_at,
            expires_at=scan.expires_at,
        )
        self.db.add(row)
        self.db.commit()
        return scan

    def get(self, user_id: str, scan_id: str) -> ScanRecord | None:
        row = self.db.scalar(
            select(ScanRow).where(ScanRow.id == scan_id, ScanRow.user_id == user_id)
        )
        return _to_scan(row) if row else None

    def list_for_user(self, user_id: str, limit: int = 20, offset: int = 0) -> list[ScanRecord]:
        rows = self.db.scalars(
            select(ScanRow)
            .where(ScanRow.user_id == user_id)
            .order_by(ScanRow.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return [_to_scan(r) for r in rows]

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
        values: dict[str, object] = {"status": status, "stage": stage}
        if summary_json is not None:
            values["summary_json"] = summary_json
        if analyzers_json is not None:
            values["analyzers_json"] = analyzers_json
        if warnings_json is not None:
            values["warnings_json"] = warnings_json
        if ai_explained_count is not None:
            values["ai_explained_count"] = ai_explained_count
        self.db.execute(update(ScanRow).where(ScanRow.id == scan_id).values(**values))
        self.db.commit()

    def save_patched(self, scan_id: str, patched_code_text: str, patched_sha256: str) -> None:
        self.db.execute(
            update(ScanRow)
            .where(ScanRow.id == scan_id)
            .values(patched_code_text=patched_code_text, patched_sha256=patched_sha256)
        )
        self.db.commit()

    def update_summary(self, scan_id: str, summary_json: str) -> None:
        self.db.execute(
            update(ScanRow).where(ScanRow.id == scan_id).values(summary_json=summary_json)
        )
        self.db.commit()

    def delete(self, user_id: str, scan_id: str) -> bool:
        res = self.db.execute(
            delete(ScanRow).where(ScanRow.id == scan_id, ScanRow.user_id == user_id)
        )
        self.db.commit()
        return bool(getattr(res, "rowcount", 0))

    def delete_expired(self, now: datetime) -> list[str]:
        expired_ids = list(
            self.db.scalars(select(ScanRow.id).where(ScanRow.expires_at < now)).all()
        )
        if expired_ids:
            self.db.execute(delete(ScanRow).where(ScanRow.id.in_(expired_ids)))
            self.db.commit()
        return expired_ids

    def fail_stale_scans(self, cutoff: datetime) -> int:
        res = self.db.execute(
            update(ScanRow)
            .where(ScanRow.status.in_(["queued", "running"]), ScanRow.created_at < cutoff)
            .values(
                status="failed",
                stage="failed",
                warnings_json='["Scan interrupted before completion; please re-run"]',
            )
        )
        self.db.commit()
        return int(getattr(res, "rowcount", 0) or 0)


class SqlFindingRepository(FindingRepository):
    """SQLAlchemy FindingRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def bulk_create(self, findings: list[FindingRecord]) -> None:
        rows = [
            FindingRow(
                id=f.id,
                scan_id=f.scan_id,
                rule_id=f.rule_id,
                source_tool=f.source_tool,
                cwe=f.cwe,
                owasp=f.owasp,
                severity=f.severity,
                confidence=f.confidence,
                file=f.file,
                line=f.line,
                end_line=f.end_line,
                snippet=f.snippet,
                language=f.language,
                status=f.status,
                title=f.title,
                needs_review=f.needs_review,
                fingerprint=f.fingerprint,
                enclosing_function=f.enclosing_function,
                explanation_json=f.explanation_json,
                impact_json=f.impact_json,
                created_at=f.created_at,
            )
            for f in findings
        ]
        self.db.add_all(rows)
        self.db.commit()

    def list_for_scan(
        self,
        user_id: str,
        scan_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[FindingRecord]:
        stmt = (
            select(FindingRow)
            .join(ScanRow, FindingRow.scan_id == ScanRow.id)
            .where(FindingRow.scan_id == scan_id, ScanRow.user_id == user_id)
        )
        if severity:
            stmt = stmt.where(FindingRow.severity == severity)
        if status:
            stmt = stmt.where(FindingRow.status == status)
        rows = self.db.scalars(stmt.order_by(FindingRow.line.asc())).all()
        return [_to_finding(r) for r in rows]

    def get(self, user_id: str, finding_id: str) -> FindingRecord | None:
        row = self.db.scalar(
            select(FindingRow)
            .join(ScanRow, FindingRow.scan_id == ScanRow.id)
            .where(FindingRow.id == finding_id, ScanRow.user_id == user_id)
        )
        return _to_finding(row) if row else None

    def update_status(self, finding_id: str, status: str) -> None:
        self.db.execute(update(FindingRow).where(FindingRow.id == finding_id).values(status=status))
        self.db.commit()

    def bulk_update_status(self, finding_ids: list[str], status: str) -> None:
        if not finding_ids:
            return
        self.db.execute(
            update(FindingRow).where(FindingRow.id.in_(finding_ids)).values(status=status)
        )
        self.db.commit()

    def save_explanation_and_impact(
        self,
        finding_id: str,
        explanation_json: str,
        impact_json: str,
    ) -> None:
        self.db.execute(
            update(FindingRow)
            .where(FindingRow.id == finding_id)
            .values(explanation_json=explanation_json, impact_json=impact_json)
        )
        self.db.commit()


class SqlFixRepository(FixRepository):
    """SQLAlchemy FixRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, fix: FixRecord) -> FixRecord:
        row = FixRow(
            id=fix.id,
            finding_id=fix.finding_id,
            diff=fix.diff,
            reasoning_json=fix.reasoning_json,
            source=fix.source,
            status=fix.status,
            checks_json=fix.checks_json,
            created_at=fix.created_at,
            approved_at=fix.approved_at,
        )
        self.db.add(row)
        self.db.commit()
        return fix

    def bulk_create(self, fixes: list[FixRecord]) -> None:
        if not fixes:
            return
        rows = [
            FixRow(
                id=fix.id,
                finding_id=fix.finding_id,
                diff=fix.diff,
                reasoning_json=fix.reasoning_json,
                source=fix.source,
                status=fix.status,
                checks_json=fix.checks_json,
                created_at=fix.created_at,
                approved_at=fix.approved_at,
            )
            for fix in fixes
        ]
        self.db.add_all(rows)
        self.db.commit()

    def get_latest_for_finding(self, finding_id: str) -> FixRecord | None:
        row = self.db.scalar(
            select(FixRow).where(FixRow.finding_id == finding_id).order_by(FixRow.created_at.desc())
        )
        return _to_fix(row) if row else None

    def list_latest_for_scan(self, scan_id: str) -> dict[str, FixRecord]:
        rows = self.db.scalars(
            select(FixRow)
            .join(FindingRow, FixRow.finding_id == FindingRow.id)
            .where(FindingRow.scan_id == scan_id)
            .order_by(FixRow.created_at.desc())
        ).all()
        latest: dict[str, FixRecord] = {}
        for row in rows:
            if row.finding_id not in latest:
                latest[row.finding_id] = _to_fix(row)
        return latest

    def set_status(
        self,
        fix_id: str,
        status: str,
        approved_at: datetime | None = None,
    ) -> None:
        values: dict[str, object] = {"status": status}
        if approved_at is not None:
            values["approved_at"] = approved_at
        self.db.execute(update(FixRow).where(FixRow.id == fix_id).values(**values))
        self.db.commit()

    def bulk_set_status(
        self,
        fix_ids: list[str],
        status: str,
        approved_at: datetime | None = None,
    ) -> None:
        if not fix_ids:
            return
        values: dict[str, object] = {"status": status}
        if approved_at is not None:
            values["approved_at"] = approved_at
        self.db.execute(update(FixRow).where(FixRow.id.in_(fix_ids)).values(**values))
        self.db.commit()


class SqlVerificationRepository(VerificationRepository):
    """SQLAlchemy VerificationRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, ver: VerificationRecord) -> VerificationRecord:
        row = VerificationRow(
            id=ver.id,
            finding_id=ver.finding_id,
            fix_id=ver.fix_id,
            verdict=ver.verdict,
            resolved_json=ver.resolved_json,
            still_open_json=ver.still_open_json,
            new_findings_json=ver.new_findings_json,
            patch_checks_json=ver.patch_checks_json,
            sha_before=ver.sha_before,
            sha_after=ver.sha_after,
            analyzers_json=ver.analyzers_json,
            created_at=ver.created_at,
        )
        self.db.add(row)
        self.db.commit()
        return ver

    def bulk_create(self, verifications: list[VerificationRecord]) -> None:
        if not verifications:
            return
        rows = [
            VerificationRow(
                id=ver.id,
                finding_id=ver.finding_id,
                fix_id=ver.fix_id,
                verdict=ver.verdict,
                resolved_json=ver.resolved_json,
                still_open_json=ver.still_open_json,
                new_findings_json=ver.new_findings_json,
                patch_checks_json=ver.patch_checks_json,
                sha_before=ver.sha_before,
                sha_after=ver.sha_after,
                analyzers_json=ver.analyzers_json,
                created_at=ver.created_at,
            )
            for ver in verifications
        ]
        self.db.add_all(rows)
        self.db.commit()

    def latest_for_finding(self, finding_id: str) -> VerificationRecord | None:
        row = self.db.scalar(
            select(VerificationRow)
            .where(VerificationRow.finding_id == finding_id)
            .order_by(VerificationRow.created_at.desc())
        )
        return _to_ver(row) if row else None

    def list_latest_for_scan(self, scan_id: str) -> dict[str, VerificationRecord]:
        rows = self.db.scalars(
            select(VerificationRow)
            .join(FindingRow, VerificationRow.finding_id == FindingRow.id)
            .where(FindingRow.scan_id == scan_id)
            .order_by(VerificationRow.created_at.desc())
        ).all()
        latest: dict[str, VerificationRecord] = {}
        for row in rows:
            if row.finding_id not in latest:
                latest[row.finding_id] = _to_ver(row)
        return latest


class SqlReportRepository(ReportRepository):
    """SQLAlchemy ReportRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, report: ReportRecord) -> ReportRecord:
        row = ReportRow(
            id=report.id,
            scan_id=report.scan_id,
            format=report.format,
            path=report.path,
            sha256=report.sha256,
            created_at=report.created_at,
        )
        self.db.add(row)
        self.db.commit()
        return report

    def get(self, user_id: str, report_id: str) -> ReportRecord | None:
        row = self.db.scalar(
            select(ReportRow)
            .join(ScanRow, ReportRow.scan_id == ScanRow.id)
            .where(ReportRow.id == report_id, ScanRow.user_id == user_id)
        )
        if row is None:
            return None
        return ReportRecord(
            id=row.id,
            scan_id=row.scan_id,
            format=row.format,
            path=row.path,
            sha256=row.sha256,
            created_at=row.created_at,
        )

    def list_paths_for_scans(self, scan_ids: list[str]) -> list[str]:
        if not scan_ids:
            return []
        return list(
            self.db.scalars(select(ReportRow.path).where(ReportRow.scan_id.in_(scan_ids))).all()
        )


class SqlAuditRepository(AuditRepository):
    """SQLAlchemy append-only AuditRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def append(self, record: AuditRecord) -> AuditRecord:
        row = AuditLogRow(
            id=record.id,
            user_id=record.user_id,
            event=record.event,
            detail_json=record.detail_json,
            ip_hash=record.ip_hash,
            created_at=record.created_at,
        )
        self.db.add(row)
        self.db.commit()
        return record

    def list_own(self, user_id: str, limit: int = 50) -> list[AuditRecord]:
        rows = self.db.scalars(
            select(AuditLogRow)
            .where(AuditLogRow.user_id == user_id)
            .order_by(AuditLogRow.created_at.desc())
            .limit(limit)
        ).all()
        return [
            AuditRecord(
                id=r.id,
                user_id=r.user_id,
                event=r.event,
                detail_json=r.detail_json,
                ip_hash=r.ip_hash,
                created_at=r.created_at,
            )
            for r in rows
        ]


class SqlPasswordResetRepository(PasswordResetRepository):
    """SQLAlchemy PasswordResetRepository."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, record: PasswordResetTokenRecord) -> PasswordResetTokenRecord:
        row = PasswordResetTokenRow(
            id=record.id,
            user_id=record.user_id,
            token_hash=record.token_hash,
            expires_at=record.expires_at,
            used_at=record.used_at,
            created_at=record.created_at,
        )
        self.db.add(row)
        self.db.commit()
        return record

    def get_active_by_hash(
        self, token_hash: str, now: datetime
    ) -> PasswordResetTokenRecord | None:
        row = self.db.scalar(
            select(PasswordResetTokenRow).where(
                PasswordResetTokenRow.token_hash == token_hash,
                PasswordResetTokenRow.used_at.is_(None),
            )
        )
        if row is None:
            return None
        exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        cmp_now = now if now.tzinfo else now.replace(tzinfo=UTC)
        if exp <= cmp_now:
            return None
        return PasswordResetTokenRecord(
            id=row.id,
            user_id=row.user_id,
            token_hash=row.token_hash,
            expires_at=exp,
            used_at=row.used_at,
            created_at=row.created_at,
        )

    def mark_used(self, token_id: str, used_at: datetime) -> None:
        self.db.execute(
            update(PasswordResetTokenRow)
            .where(PasswordResetTokenRow.id == token_id)
            .values(used_at=used_at)
        )
        self.db.commit()

    def invalidate_for_user(self, user_id: str, used_at: datetime) -> None:
        self.db.execute(
            update(PasswordResetTokenRow)
            .where(
                PasswordResetTokenRow.user_id == user_id,
                PasswordResetTokenRow.used_at.is_(None),
            )
            .values(used_at=used_at)
        )
        self.db.commit()
