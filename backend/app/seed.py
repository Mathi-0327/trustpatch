"""Seed demo user and completed scan of samples/vuln_app.py for hackathon demo."""

import asyncio
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.config import get_settings
from app.core.security import hash_password
from app.db.session import get_session_factory, init_db
from app.domain.enums import ScanStatus
from app.domain.schemas import ScanSummary
from app.repositories.base import ScanRecord, UserRecord
from app.repositories.sql import SqlScanRepository, SqlUserRepository
from app.services.retention import sha256_text
from app.services.scan_service import execute_scan_job

DEMO_EMAIL = "demo@trustpatch.local"


async def seed_demo_data() -> str:
    """Create demo user and one completed scan if not already present."""
    init_db()
    settings = get_settings()
    factory = get_session_factory()
    db = factory()
    try:
        user_repo = SqlUserRepository(db)
        scan_repo = SqlScanRepository(db)

        user = user_repo.get_by_email(DEMO_EMAIL)
        if user is None:
            user = user_repo.create(
                UserRecord(
                    id=str(uuid.uuid4()),
                    email=DEMO_EMAIL,
                    password_hash=hash_password(secrets.token_urlsafe(32)),
                    created_at=datetime.now(UTC),
                )
            )

        existing = scan_repo.list_for_user(user.id, limit=1)
        if existing:
            return existing[0].id

        sample_path = settings.samples_dir / "vuln_app.py"
        if not sample_path.exists():
            sample_path = Path(__file__).resolve().parents[2] / "samples" / "vuln_app.py"
        code = sample_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        digest = sha256_text(code)
        now = datetime.now(UTC)
        scan_id = str(uuid.uuid4())
        scan_repo.create(
            ScanRecord(
                id=scan_id,
                user_id=user.id,
                filename="vuln_app.py",
                language="python",
                code_text=code,
                patched_code_text=code,
                code_sha256=digest,
                patched_sha256=digest,
                status=ScanStatus.QUEUED.value,
                stage="queued",
                summary_json=ScanSummary().model_dump_json(),
                analyzers_json="[]",
                warnings_json="[]",
                ai_explained_count=0,
                created_at=now,
                expires_at=now + timedelta(days=settings.retention_days),
            )
        )
    finally:
        db.close()

    await execute_scan_job(scan_id, user.id, use_ai=False, session_factory=factory)
    return scan_id


if __name__ == "__main__":
    sid = asyncio.run(seed_demo_data())
    print(json.dumps({"seeded_scan_id": sid, "demo_email": DEMO_EMAIL}))
