"""Fix and verification endpoints: approve, reject, regenerate, approve-all."""

from fastapi import APIRouter, Body, Depends, Request, Response

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.core.errors import AppError
from app.domain.enums import FindingStatus, FixStatus
from app.domain.schemas import (
    ApproveAllResponse,
    ApproveCustomPatchRequest,
    FixOut,
    VerificationOut,
)
from app.domain.state_machine import InvalidStateTransitionError, transition_finding
from app.repositories.base import UserRecord
from app.services.retention import record_audit_event
from app.services.scan_service import (
    approve_all_fixes,
    approve_and_verify_finding,
    regenerate_fix_proposal,
)

router = APIRouter(tags=["fixes"])


@router.post("/findings/{finding_id}/fix/approve", response_model=VerificationOut)
async def approve_fix(
    request: Request,
    finding_id: str,
    body: ApproveCustomPatchRequest | None = Body(default=None),  # noqa: B008
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> VerificationOut:
    """Approve proposed (or custom demo) fix, apply to copy, and verify by re-scan."""
    custom_diff = body.diff if body is not None else None
    result = await approve_and_verify_finding(
        user_id=current_user.id,
        finding_id=finding_id,
        custom_diff=custom_diff,
        scan_repo=repos.scans,
        finding_repo=repos.findings,
        fix_repo=repos.fixes,
        ver_repo=repos.verifications,
    )
    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit,
        current_user.id,
        "fix_approved",
        {"finding_id": finding_id, "verdict": result.verdict.value},
        ip,
    )
    return result


@router.post("/findings/{finding_id}/fix/reject", status_code=204)
async def reject_fix(
    finding_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> Response:
    """Reject a proposed fix and return finding to explained state."""
    rec = repos.findings.get(current_user.id, finding_id)
    if rec is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    try:
        next_status = transition_finding(FindingStatus(rec.status), FindingStatus.EXPLAINED)
    except InvalidStateTransitionError as exc:
        raise AppError("CONFLICT", str(exc), 409) from exc

    fix = repos.fixes.get_latest_for_finding(finding_id)
    if fix is not None:
        repos.fixes.set_status(fix.id, FixStatus.REJECTED.value)
    repos.findings.update_status(finding_id, next_status.value)
    return Response(status_code=204)


@router.post("/findings/{finding_id}/fix/regenerate", response_model=FixOut)
async def regenerate_fix(
    finding_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> FixOut:
    """Generate a new fix proposal for a finding."""
    return await regenerate_fix_proposal(
        user_id=current_user.id,
        finding_id=finding_id,
        scan_repo=repos.scans,
        finding_repo=repos.findings,
        fix_repo=repos.fixes,
    )


@router.post("/scans/{scan_id}/fix/approve-all", response_model=ApproveAllResponse)
async def approve_all(
    request: Request,
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> ApproveAllResponse:
    """Apply and verify all proposed non-info fixes sequentially (P1)."""
    res = await approve_all_fixes(
        user_id=current_user.id,
        scan_id=scan_id,
        scan_repo=repos.scans,
        finding_repo=repos.findings,
        fix_repo=repos.fixes,
        ver_repo=repos.verifications,
    )
    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit,
        current_user.id,
        "fix_approve_all",
        {"scan_id": scan_id, "resolved": res.resolved_count},
        ip,
    )
    return res
