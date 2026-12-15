"""Report creation and secure download endpoints with cloud-safe regeneration."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.core.errors import AppError
from app.domain.enums import SEVERITY_RANK, Severity
from app.domain.schemas import CreateReportRequest, CreateReportResponse, FindingOut
from app.reports.generator import write_report_artifact
from app.repositories.base import ReportRecord, ScanRecord, UserRecord
from app.services.retention import record_audit_event
from app.services.scan_service import finding_record_to_out, scan_record_to_out

router = APIRouter(tags=["reports"])

_MIME_TYPES = {
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
    "json": "application/json; charset=utf-8",
}


def _build_report_bytes(
    report_id: str,
    fmt: str,
    user_id: str,
    scan: ScanRecord,
    repos: RepoBundle,
) -> tuple[Path, str]:
    rows = repos.findings.list_for_scan(user_id, scan.id)
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(Severity(r.severity), 1), r.line))
    latest_fixes = repos.fixes.list_latest_for_scan(scan.id)
    latest_vers = repos.verifications.list_latest_for_scan(scan.id)
    findings_out: list[FindingOut] = [
        finding_record_to_out(rec, latest_fixes.get(rec.id), latest_vers.get(rec.id))
        for rec in rows
    ]

    scan_out = scan_record_to_out(scan, len(findings_out))
    return write_report_artifact(
        report_id,
        fmt,
        scan_out,
        findings_out,
        original_code=scan.code_text,
        patched_code=scan.patched_code_text,
    )


@router.post("/scans/{scan_id}/reports", response_model=CreateReportResponse, status_code=201)
async def create_report(
    request: Request,
    scan_id: str,
    body: CreateReportRequest,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> CreateReportResponse:
    """Generate an HTML, PDF, or JSON security report for a scan."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)

    report_id = str(uuid.uuid4())
    path, digest = _build_report_bytes(report_id, body.format, current_user.id, scan, repos)
    repos.reports.create(
        ReportRecord(
            id=report_id,
            scan_id=scan_id,
            format=body.format,
            path=str(path),
            sha256=digest,
            created_at=datetime.now(UTC),
        )
    )
    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit,
        current_user.id,
        "report_exported",
        {"scan_id": scan_id, "format": body.format, "report_id": report_id},
        ip,
    )
    return CreateReportResponse(
        id=report_id,
        format=body.format,
        download_url=f"/api/reports/{report_id}/download",
    )


@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> Response:
    """Download a report, regenerating cleanly from Postgres if ephemeral container disk reset."""
    report = repos.reports.get(current_user.id, report_id)
    if report is None:
        raise AppError("NOT_FOUND", "Report not found", 404)

    path = Path(report.path)
    if not path.exists() or not path.is_file():
        scan = repos.scans.get(current_user.id, report.scan_id)
        if scan is None:
            raise AppError("NOT_FOUND", "Report scan missing", 404)
        path, _ = _build_report_bytes(report.id, report.format, current_user.id, scan, repos)

    filename = f"trustpatch-report-{report.scan_id[:8]}.{report.format}"
    return Response(
        content=path.read_bytes(),
        media_type=_MIME_TYPES.get(report.format, "application/octet-stream"),
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
