"""Scan endpoints: create, poll status, get code/patched, list history, delete."""

import json
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response

from app.analyzers.factory import LanguageAdapterFactory
from app.analyzers.normalise import normalise_and_dedupe
from app.analyzers.syntax_checks import SyntaxAndErrorAnalyzer
from app.api.deps import RepoBundle, get_current_user, get_repos
from app.core.errors import AppError
from app.core.rate_limit import limiter
from app.db.session import get_session_factory
from app.domain.enums import ScanStatus
from app.domain.models import RawFinding
from app.domain.schemas import (
    BatchCreateScanRequest,
    BatchCreateScanResponse,
    BatchScanCreatedItem,
    CreateScanRequest,
    CreateScanResponse,
    LiveCheckResponse,
    LiveDiagnosticOut,
    ScanCodeOut,
    ScanListItem,
    ScanOut,
    ScanSummary,
)
from app.pipeline.context import ScanContext
from app.pipeline.stages import ParseStage, ValidateStage
from app.repositories.base import UserRecord
from app.services.retention import record_audit_event
from app.services.scan_service import (
    create_scan_record,
    execute_scan_job,
    scan_record_to_out,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=CreateScanResponse, status_code=202)
@limiter.limit("20/minute")
async def create_scan(
    request: Request,
    body: CreateScanRequest,
    background_tasks: BackgroundTasks,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> CreateScanResponse:
    """Validate input synchronously and enqueue static analysis pipeline."""
    scan = await create_scan_record(
        user_id=current_user.id,
        filename=body.filename,
        language=body.language,
        raw_code=body.code,
        scan_repo=repos.scans,
        is_demo=(current_user.email == "demo@trustpatch.local"),
    )
    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit,
        current_user.id,
        "scan_created",
        {"scan_id": scan.id, "filename": scan.filename},
        ip,
    )
    background_tasks.add_task(
        execute_scan_job,
        scan.id,
        current_user.id,
        body.options.use_ai,
        get_session_factory(),
    )
    return CreateScanResponse(id=scan.id, status=ScanStatus(scan.status))


@router.post("/batch", response_model=BatchCreateScanResponse, status_code=202)
@limiter.limit("10/minute")
async def create_batch_scan(
    request: Request,
    body: BatchCreateScanRequest,
    background_tasks: BackgroundTasks,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> BatchCreateScanResponse:
    """Validate and enqueue multiple files from a folder or archive in one request."""
    created_items: list[BatchScanCreatedItem] = []
    session_factory = get_session_factory()
    for idx, item in enumerate(body.files):
        scan = await create_scan_record(
            user_id=current_user.id,
            filename=item.filename,
            language=item.language,
            raw_code=item.code,
            scan_repo=repos.scans,
            is_demo=(current_user.email == "demo@trustpatch.local"),
        )
        created_items.append(
            BatchScanCreatedItem(
                index=idx,
                id=scan.id,
                filename=scan.filename,
                status=ScanStatus(scan.status),
            )
        )
        background_tasks.add_task(
            execute_scan_job,
            scan.id,
            current_user.id,
            body.options.use_ai,
            session_factory,
        )

    ip = request.client.host if request.client else "unknown"
    record_audit_event(
        repos.audit,
        current_user.id,
        "batch_scan_created",
        {"count": len(created_items), "scan_ids": [c.id for c in created_items]},
        ip,
    )
    return BatchCreateScanResponse(created=created_items)


@router.get("", response_model=list[ScanListItem])
async def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> list[ScanListItem]:
    """List current user's scans newest-first."""
    scans = repos.scans.list_for_user(current_user.id, limit=limit, offset=offset)
    items: list[ScanListItem] = []
    for s in scans:
        summary_data = json.loads(s.summary_json or "{}")
        summary = ScanSummary.model_validate(summary_data) if summary_data else ScanSummary()
        items.append(
            ScanListItem(
                id=s.id,
                status=ScanStatus(s.status),
                filename=s.filename,
                language=s.language,
                created_at=s.created_at,
                summary=summary,
            )
        )
    return items


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> ScanOut:
    """Fetch scan status and summary (returns 404 if missing or owned by another user)."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    findings = repos.findings.list_for_scan(current_user.id, scan_id)
    return scan_record_to_out(scan, len(findings))


@router.get("/{scan_id}/code", response_model=ScanCodeOut)
async def get_scan_code(
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> ScanCodeOut:
    """Return original submitted code for the scan."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    return ScanCodeOut(code=scan.code_text)


@router.get("/{scan_id}/patched", response_model=ScanCodeOut)
async def get_scan_patched_code(
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> ScanCodeOut:
    """Return current patched copy of the code."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    return ScanCodeOut(code=scan.patched_code_text)


@router.get("/{scan_id}/download")
async def download_patched_code(
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> Response:
    """Download the corrected/patched code in its original file format."""
    scan = repos.scans.get(current_user.id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    dl_name = scan.filename if scan.filename.startswith("fixed_") else f"fixed_{scan.filename}"
    return Response(
        content=scan.patched_code_text.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{dl_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/{scan_id}", status_code=204)
async def delete_scan(
    request: Request,
    scan_id: str,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> Response:
    """Hard-delete a scan, its findings, and any generated report files."""
    report_paths = repos.reports.list_paths_for_scans([scan_id])
    deleted = repos.scans.delete(current_user.id, scan_id)
    if not deleted:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    for raw_path in report_paths:
        p = Path(raw_path)
        if p.exists() and p.is_file():
            p.unlink(missing_ok=True)
    ip = request.client.host if request.client else "unknown"
    record_audit_event(repos.audit, current_user.id, "scan_deleted", {"scan_id": scan_id}, ip)
    return Response(status_code=204)


@router.post("/check", response_model=LiveCheckResponse)
@limiter.limit("60/minute")
async def live_code_check(
    request: Request,
    body: CreateScanRequest,
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
) -> LiveCheckResponse:
    """Fast live syntax, bracket, typo, and lightweight pattern check (no execution, no DB)."""
    _ = (request, current_user)
    ctx = await ValidateStage().run(
        ScanContext(raw_code=body.code, filename=body.filename, language=body.language)
    )
    ctx = await ParseStage().run(ctx)
    adapter = LanguageAdapterFactory.for_language(
        ctx.language, filename=ctx.filename, source_code=ctx.code_text
    )
    # Run in-process analyzers only (Syntax + AST/Pattern) for sub-20ms live editor feedback
    raw_all: list[RawFinding] = []
    for analyzer in adapter.analyzers:
        if analyzer.name in {"bandit", "semgrep"}:
            continue
        raw_list, _ = await analyzer.analyze(Path(ctx.filename), ctx.code_text, ctx.parsed_ast)
        raw_all.extend(raw_list)
    if not any(a.name == "syntax" for a in adapter.analyzers):
        raw_list, _ = await SyntaxAndErrorAnalyzer(ctx.language).analyze(
            Path(ctx.filename), ctx.code_text, ctx.parsed_ast
        )
        raw_all.extend(raw_list)

    findings = normalise_and_dedupe(raw_all, ctx.filename, ctx.language)
    diags = [
        LiveDiagnosticOut(
            line=f.line,
            end_line=f.end_line,
            severity=f.severity,
            rule_id=f.rule_id,
            cwe=f.cwe,
            title=f.title,
            category=f.category,
        )
        for f in findings
    ]
    err_cnt = sum(1 for d in diags if d.rule_id.startswith("ERR-"))
    sec_cnt = len(diags) - err_cnt
    return LiveCheckResponse(
        language=ctx.language,
        error_count=err_cnt,
        security_count=sec_cnt,
        diagnostics=diags,
    )
