"""Finding endpoints: list per scan, detail, false positive, regenerate explanation."""

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.core.errors import AppError
from app.core.rate_limit import limiter
from app.domain.enums import SEVERITY_RANK, FindingStatus, Severity
from app.domain.schemas import FindingOut
from app.domain.state_machine import InvalidStateTransitionError, transition_finding
from app.repositories.base import UserRecord
from app.services.retention import record_audit_event
from app.services.scan_service import (
    compute_summary,
    finding_record_to_out,
    regenerate_explanation,
)

router = APIRouter(tags=["findings"])


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def list_findings(
    scan_id: str,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> list[FindingOut]:
    """List normalised findings for a scan owned by current_user."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    rows = repos.findings.list_for_scan(current_user.id, scan_id, severity=severity, status=status)
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(Severity(r.severity), 1), r.line))
    latest_fixes = repos.fixes.list_latest_for_scan(scan_id)
    latest_vers = repos.verifications.list_latest_for_scan(scan_id)
    return [
        finding_record_to_out(rec, latest_fixes.get(rec.id), latest_vers.get(rec.id))
        for rec in rows
    ]


@router.get("/findings/{finding_id}", response_model=FindingOut)
async def get_finding(
    finding_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> FindingOut:
    """Get a single finding with explanation, impact, fix, and verification."""
    rec = repos.findings.get(current_user.id, finding_id)
    if rec is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    fix = repos.fixes.get_latest_for_finding(rec.id)
    ver = repos.verifications.latest_for_finding(rec.id)
    return finding_record_to_out(rec, fix, ver)


@router.post("/findings/{finding_id}/false-positive", response_model=FindingOut)
async def mark_false_positive(
    request: Request,
    finding_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> FindingOut:
    """Mark a finding as false positive (P1)."""
    rec = repos.findings.get(current_user.id, finding_id)
    if rec is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    try:
        next_status = transition_finding(FindingStatus(rec.status), FindingStatus.FALSE_POSITIVE)
    except InvalidStateTransitionError as exc:
        raise AppError("CONFLICT", str(exc), 409) from exc

    repos.findings.update_status(finding_id, next_status.value)
    all_rows = repos.findings.list_for_scan(current_user.id, rec.scan_id)
    repos.scans.update_summary(rec.scan_id, compute_summary(all_rows).model_dump_json())

    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit, current_user.id, "finding_false_positive", {"finding_id": finding_id}, ip
    )

    updated = repos.findings.get(current_user.id, finding_id)
    assert updated is not None
    fix = repos.fixes.get_latest_for_finding(updated.id)
    ver = repos.verifications.latest_for_finding(updated.id)
    return finding_record_to_out(updated, fix, ver)


@router.post("/findings/{finding_id}/explain", response_model=FindingOut)
@limiter.limit("10/minute")
async def explain_finding(
    request: Request,
    finding_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> FindingOut:
    """Regenerate explanation for a finding."""
    _ = request
    await regenerate_explanation(current_user.id, finding_id, repos.scans, repos.findings)
    rec = repos.findings.get(current_user.id, finding_id)
    if rec is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    fix = repos.fixes.get_latest_for_finding(rec.id)
    ver = repos.verifications.latest_for_finding(rec.id)
    return finding_record_to_out(rec, fix, ver)
