"""Retention cleanup and audit logging helpers."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.core.security import hash_client_ip
from app.repositories.base import AuditRecord, AuditRepository, ReportRepository, ScanRepository


def record_audit_event(
    audit_repo: AuditRepository,
    user_id: str | None,
    event: str,
    detail: dict[str, object],
    client_ip: str = "unknown",
) -> None:
    """Append a security audit event without code or secrets."""
    audit_repo.append(
        AuditRecord(
            id=str(uuid.uuid4()),
            user_id=user_id,
            event=event,
            detail_json=json.dumps(detail, default=str),
            ip_hash=hash_client_ip(client_ip),
            created_at=datetime.now(UTC),
        )
    )


def run_retention_cleanup(
    scan_repo: ScanRepository,
    report_repo: ReportRepository,
) -> int:
    """Mark stale interrupted scans as failed and delete expired scans/artifacts."""
    now = datetime.now(UTC)
    scan_repo.fail_stale_scans(now - timedelta(minutes=3))
    expired_ids = scan_repo.delete_expired(now)
    if not expired_ids:
        return 0
    for raw_path in report_repo.list_paths_for_scans(expired_ids):
        p = Path(raw_path)
        if p.exists() and p.is_file():
            p.unlink(missing_ok=True)
    return len(expired_ids)


def sha256_text(text: str) -> str:
    """Return SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
