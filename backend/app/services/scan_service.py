"""Scan orchestration, finding serialisation, and fix/verification service."""

import json
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session, sessionmaker

from app.ai.explain import ExplainService
from app.ai.remediate import RemediateService
from app.config import get_settings
from app.core.errors import AppError
from app.core.logging import get_logger
from app.domain.enums import (
    Confidence,
    FindingStatus,
    FixStatus,
    ScanStatus,
    Severity,
    Source,
    Verdict,
)
from app.domain.models import NormalisedFinding
from app.domain.schemas import (
    AnalyzerRunOut,
    ApproveAllResponse,
    ExplanationOut,
    FindingOut,
    FixOut,
    ImpactOut,
    NewFindingOut,
    PatchChecksOut,
    ScanOut,
    ScanSummary,
    VerificationFindingRef,
    VerificationOut,
)
from app.domain.state_machine import InvalidStateTransitionError, transition_finding
from app.fixes.patcher import PatchCheckResult, check_patch_safety
from app.fixes.templates import propose_template_fix
from app.fixes.verify import VerificationResultData, VerificationService
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import Pipeline, build_detection_pipeline
from app.pipeline.stages import DetectStage, ExplainStage, ParseStage, RemediateStage, ValidateStage
from app.repositories.base import (
    FindingRecord,
    FindingRepository,
    FixRecord,
    FixRepository,
    ScanRecord,
    ScanRepository,
    VerificationRecord,
    VerificationRepository,
)
from app.repositories.sql import (
    SqlFindingRepository,
    SqlFixRepository,
    SqlScanRepository,
)
from app.services.retention import sha256_text

logger = get_logger("trustpatch.scans")


def compute_summary(findings: list[FindingRecord]) -> ScanSummary:
    """Compute severity counts and resolved/open counts from stored findings."""
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    resolved = 0
    open_count = 0
    for f in findings:
        sev = f.severity if f.severity in by_sev else "info"
        by_sev[sev] += 1
        if f.status in {FindingStatus.VERIFIED.value, FindingStatus.FALSE_POSITIVE.value}:
            resolved += 1
        else:
            open_count += 1
    return ScanSummary(
        total=len(findings),
        by_severity=by_sev,
        resolved=resolved,
        open=open_count,
    )


def scan_record_to_out(scan: ScanRecord, finding_count: int) -> ScanOut:
    """Convert ScanRecord into ScanOut schema."""
    summary_data = json.loads(scan.summary_json or "{}")
    summary = ScanSummary.model_validate(summary_data) if summary_data else ScanSummary()
    analyzers_raw = json.loads(scan.analyzers_json or "[]")
    analyzers = [AnalyzerRunOut.model_validate(a) for a in analyzers_raw]
    warnings = [str(w) for w in json.loads(scan.warnings_json or "[]")]
    return ScanOut(
        id=scan.id,
        status=ScanStatus(scan.status),
        stage=scan.stage,
        filename=scan.filename,
        language=scan.language,
        code_sha256=scan.code_sha256,
        patched_sha256=scan.patched_sha256,
        created_at=scan.created_at,
        summary=summary,
        analyzers=analyzers,
        warnings=warnings,
        ai_explained_count=scan.ai_explained_count,
        ai_total_count=finding_count,
    )


def finding_record_to_out(
    rec: FindingRecord,
    fix: FixRecord | None,
    ver: VerificationRecord | None,
) -> FindingOut:
    """Convert FindingRecord + optional fix/verification into FindingOut schema."""
    exp = (
        ExplanationOut.model_validate(json.loads(rec.explanation_json))
        if rec.explanation_json
        else None
    )
    imp = ImpactOut.model_validate(json.loads(rec.impact_json)) if rec.impact_json else None
    fix_out = None
    if fix is not None:
        fix_out = FixOut(
            id=fix.id,
            diff=fix.diff,
            reasoning=[str(r) for r in json.loads(fix.reasoning_json or "[]")],
            source=Source(fix.source),
            status=FixStatus(fix.status),
        )
    ver_out = None
    if ver is not None:
        ver_out = VerificationOut(
            finding_id=ver.finding_id,
            verdict=Verdict(ver.verdict),
            resolved=[
                VerificationFindingRef(finding_id=str(fid))
                for fid in json.loads(ver.resolved_json or "[]")
            ],
            still_open=[
                VerificationFindingRef(finding_id=str(fid))
                for fid in json.loads(ver.still_open_json or "[]")
            ],
            new_findings=[
                NewFindingOut.model_validate(item)
                for item in json.loads(ver.new_findings_json or "[]")
            ],
            patch_checks=PatchChecksOut.model_validate(json.loads(ver.patch_checks_json or "{}")),
            code_sha256_before=ver.sha_before,
            code_sha256_after=ver.sha_after,
            analyzers=[
                AnalyzerRunOut.model_validate(a) for a in json.loads(ver.analyzers_json or "[]")
            ],
        )

    return FindingOut(
        id=rec.id,
        scan_id=rec.scan_id,
        rule_id=rec.rule_id,
        source_tool=rec.source_tool,
        cwe=rec.cwe,
        owasp=rec.owasp,
        severity=Severity(rec.severity),
        confidence=Confidence(rec.confidence),
        file=rec.file,
        line=rec.line,
        end_line=rec.end_line,
        snippet=rec.snippet,
        language=rec.language,
        status=FindingStatus(rec.status),
        title=rec.title,
        needs_review=rec.needs_review,
        explanation=exp,
        impact=imp,
        fix=fix_out,
        verification=ver_out,
    )


def record_to_normalised(rec: FindingRecord) -> NormalisedFinding:
    """Convert persisted FindingRecord back to domain NormalisedFinding."""
    return NormalisedFinding(
        rule_id=rec.rule_id,
        source_tool=rec.source_tool,
        cwe=rec.cwe,
        owasp=rec.owasp,
        severity=Severity(rec.severity),
        confidence=Confidence(rec.confidence),
        file=rec.file,
        line=rec.line,
        end_line=rec.end_line,
        snippet=rec.snippet,
        language=rec.language,
        title=rec.title,
        category="general",
        fingerprint=rec.fingerprint,
        enclosing_function=rec.enclosing_function,
        needs_review=rec.needs_review,
    )


async def execute_scan_job(
    scan_id: str,
    user_id: str,
    use_ai: bool,
    session_factory: sessionmaker[Session],
) -> None:
    """Background task executing Parse -> Detect -> Explain -> Remediate and persisting."""
    db = session_factory()
    try:
        scan_repo = SqlScanRepository(db)
        finding_repo = SqlFindingRepository(db)
        fix_repo = SqlFixRepository(db)

        scan = scan_repo.get(user_id, scan_id)
        if scan is None:
            return

        scan_repo.update_status(scan_id, ScanStatus.RUNNING.value, "parse")
        ctx = ScanContext(
            raw_code=scan.code_text,
            filename=scan.filename,
            language=scan.language,
            use_ai=use_ai,
            code_text=scan.code_text,
            code_sha256=scan.code_sha256,
        )

        async def _on_stage(stage_name: str) -> None:
            scan_repo.update_status(scan_id, ScanStatus.RUNNING.value, stage_name)

        pipeline = Pipeline([ParseStage(), DetectStage(), ExplainStage(), RemediateStage()])
        ctx = await pipeline.run(ctx, on_stage=_on_stage)

        now = datetime.now(UTC)
        finding_records: list[FindingRecord] = []
        fix_records: list[FixRecord] = []

        for f in ctx.findings:
            fid = str(uuid.uuid4())
            exp = ctx.explanations.get(f.fingerprint)
            imp = ctx.impacts.get(f.fingerprint)
            fix_data = ctx.fixes.get(f.fingerprint)

            status = FindingStatus.EXPLAINED.value if exp else FindingStatus.DETECTED.value
            if fix_data is not None:
                status = FindingStatus.FIX_PROPOSED.value

            exp_json = (
                json.dumps(
                    {
                        "what": exp.what,
                        "why_it_matters": exp.why_it_matters,
                        "how_exploited": exp.how_exploited,
                        "how_to_fix": exp.how_to_fix,
                        "source": exp.source.value,
                    }
                )
                if exp
                else None
            )
            imp_json = (
                json.dumps(
                    {
                        "who_is_affected": imp.who_is_affected,
                        "level": imp.level,
                        "story": imp.story,
                    }
                )
                if imp
                else None
            )

            finding_records.append(
                FindingRecord(
                    id=fid,
                    scan_id=scan_id,
                    rule_id=f.rule_id,
                    source_tool=f.source_tool,
                    cwe=f.cwe,
                    owasp=f.owasp,
                    severity=f.severity.value,
                    confidence=f.confidence.value,
                    file=f.file,
                    line=f.line,
                    end_line=f.end_line,
                    snippet=f.snippet,
                    language=f.language,
                    status=status,
                    title=f.title,
                    needs_review=f.needs_review,
                    fingerprint=f.fingerprint,
                    enclosing_function=f.enclosing_function,
                    explanation_json=exp_json,
                    impact_json=imp_json,
                    created_at=now,
                )
            )

            if fix_data is not None:
                fix_records.append(
                    FixRecord(
                        id=str(uuid.uuid4()),
                        finding_id=fid,
                        diff=fix_data.diff,
                        reasoning_json=json.dumps(fix_data.reasoning),
                        source=fix_data.source,
                        status=FixStatus.PROPOSED.value,
                        checks_json=json.dumps(fix_data.checks),
                        created_at=now,
                    )
                )

        if finding_records:
            finding_repo.bulk_create(finding_records)
        if fix_records:
            fix_repo.bulk_create(fix_records)

        summary = compute_summary(finding_records)
        analyzers_payload = [
            {
                "name": a.name,
                "version": a.version,
                "ok": a.ok,
                "findings": a.findings_count,
                "ms": a.ms,
            }
            for a in ctx.analyzers
        ]
        scan_repo.update_status(
            scan_id=scan_id,
            status=ScanStatus.COMPLETED.value,
            stage="completed",
            summary_json=summary.model_dump_json(),
            analyzers_json=json.dumps(analyzers_payload),
            warnings_json=json.dumps(ctx.warnings),
            ai_explained_count=ctx.ai_explained_count,
        )
        logger.info("scan_completed", extra={"extra_fields": {"scan_id": scan_id}})
    except Exception:
        logger.exception("scan_failed", extra={"extra_fields": {"scan_id": scan_id}})
        SqlScanRepository(db).update_status(
            scan_id,
            ScanStatus.FAILED.value,
            "failed",
            warnings_json=json.dumps(["Scan failed due to internal error"]),
        )
    finally:
        db.close()


async def create_scan_record(
    user_id: str,
    filename: str,
    language: str,
    raw_code: str,
    scan_repo: ScanRepository,
    *,
    is_demo: bool = False,
) -> ScanRecord:
    """Validate input synchronously and persist queued ScanRecord."""
    ctx = await ValidateStage().run(
        ScanContext(raw_code=raw_code, filename=filename, language=language)
    )
    settings = get_settings()
    now = datetime.now(UTC)
    if is_demo:
        expires_at = now + timedelta(days=settings.demo_retention_days)
    elif settings.retention_days <= 0:
        expires_at = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)
    else:
        expires_at = now + timedelta(days=settings.retention_days)

    rec = ScanRecord(
        id=str(uuid.uuid4()),
        user_id=user_id,
        filename=ctx.filename,
        language=ctx.language,
        code_text=ctx.code_text,
        patched_code_text=ctx.code_text,
        code_sha256=ctx.code_sha256,
        patched_sha256=ctx.code_sha256,
        status=ScanStatus.QUEUED.value,
        stage="queued",
        summary_json=ScanSummary().model_dump_json(),
        analyzers_json="[]",
        warnings_json="[]",
        ai_explained_count=0,
        created_at=now,
        expires_at=expires_at,
    )
    return scan_repo.create(rec)


def _ver_data_to_out(ver: VerificationResultData) -> VerificationOut:
    return VerificationOut(
        finding_id=ver.finding_id,
        verdict=ver.verdict,
        resolved=[VerificationFindingRef(finding_id=fid) for fid in ver.resolved_ids],
        still_open=[VerificationFindingRef(finding_id=fid) for fid in ver.still_open_ids],
        new_findings=[
            NewFindingOut(
                rule_id=n.rule_id,
                line=n.line,
                severity=n.severity,
                title=n.title,
            )
            for n in ver.new_findings
        ],
        patch_checks=PatchChecksOut(
            applies_cleanly=ver.patch_checks.applies_cleanly,
            parses=ver.patch_checks.parses,
            changed_line_ratio=ver.patch_checks.changed_line_ratio,
        ),
        code_sha256_before=ver.code_sha256_before,
        code_sha256_after=ver.code_sha256_after,
        analyzers=[
            AnalyzerRunOut(
                name=a.name,
                version=a.version,
                ok=a.ok,
                findings=a.findings_count,
                ms=a.ms,
            )
            for a in ver.analyzers
        ],
    )


async def approve_and_verify_finding(
    user_id: str,
    finding_id: str,
    custom_diff: str | None,
    scan_repo: ScanRepository,
    finding_repo: FindingRepository,
    fix_repo: FixRepository,
    ver_repo: VerificationRepository,
) -> VerificationOut:
    """Approve proposed (or custom demo) patch, apply to copy, and run VerificationService."""
    finding = finding_repo.get(user_id, finding_id)
    if finding is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    scan = scan_repo.get(user_id, finding.scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)

    fix = fix_repo.get_latest_for_finding(finding_id)
    diff_to_apply = custom_diff if custom_diff is not None else (fix.diff if fix else None)
    if not diff_to_apply:
        raise AppError("NO_FIX", "No proposed fix available for this finding", 409)

    current_status = FindingStatus(finding.status)
    try:
        if custom_diff is not None and current_status == FindingStatus.EXPLAINED:
            # Allow demoing custom bad patch from explained or fix_proposed
            pass
        else:
            transition_finding(current_status, FindingStatus.APPROVED)
    except InvalidStateTransitionError as exc:
        raise AppError("CONFLICT", str(exc), 409) from exc

    if fix is None:
        fix = fix_repo.create(
            FixRecord(
                id=str(uuid.uuid4()),
                finding_id=finding_id,
                diff=diff_to_apply,
                reasoning_json=json.dumps(["Custom patch submitted for verification"]),
                source=Source.TEMPLATE.value,
                status=FixStatus.APPROVED.value,
                checks_json="{}",
                created_at=datetime.now(UTC),
                approved_at=datetime.now(UTC),
            )
        )
    else:
        fix_repo.set_status(fix.id, FixStatus.APPROVED.value, approved_at=datetime.now(UTC))
    finding_repo.update_status(finding_id, FindingStatus.APPROVED.value)

    all_findings = finding_repo.list_for_scan(user_id, scan.id)
    existing_pairs = [(f.id, record_to_normalised(f)) for f in all_findings]
    target_norm = record_to_normalised(finding)

    # Re-locate target line against current patched_code_text if prior fixes shifted lines
    current_code = scan.patched_code_text
    if custom_diff is None and fix is not None:
        # Try verifying provided diff; if it fails due to line shift, regenerate on current_code
        ver_data = await VerificationService().verify_patch(
            original_code=current_code,
            diff_text=diff_to_apply,
            target_finding_id=finding_id,
            target_finding=target_norm,
            existing_findings=existing_pairs,
            filename=scan.filename,
            language=scan.language,
        )
        if ver_data.verdict == Verdict.PATCH_REJECTED and not ver_data.patch_checks.applies_cleanly:
            # Re-detect target on current_code and regenerate template fix
            det_ctx = await Pipeline([ParseStage(), DetectStage()]).run(
                ScanContext(
                    raw_code=current_code,
                    filename=scan.filename,
                    language=scan.language,
                    code_text=current_code,
                )
            )
            relocated = next(
                (f for f in det_ctx.findings if f.fingerprint == target_norm.fingerprint),
                None,
            )
            if relocated is not None:
                tpl = propose_template_fix(relocated, current_code)
                if tpl is not None:
                    diff_to_apply = tpl.diff
                    ver_data = await VerificationService().verify_patch(
                        original_code=current_code,
                        diff_text=diff_to_apply,
                        target_finding_id=finding_id,
                        target_finding=relocated,
                        existing_findings=existing_pairs,
                        filename=scan.filename,
                        language=scan.language,
                    )
    else:
        ver_data = await VerificationService().verify_patch(
            original_code=current_code,
            diff_text=diff_to_apply,
            target_finding_id=finding_id,
            target_finding=target_norm,
            existing_findings=existing_pairs,
            filename=scan.filename,
            language=scan.language,
        )

    now = datetime.now(UTC)
    if ver_data.verdict == Verdict.RESOLVED and ver_data.patched_code is not None:
        scan_repo.save_patched(
            scan.id,
            ver_data.patched_code,
            sha256_text(ver_data.patched_code),
        )
        fix_repo.set_status(fix.id, FixStatus.APPLIED.value, approved_at=now)
        for rid in ver_data.resolved_ids:
            rec = finding_repo.get(user_id, rid)
            if rec and rec.status != FindingStatus.FALSE_POSITIVE.value:
                finding_repo.update_status(rid, FindingStatus.VERIFIED.value)
        finding_repo.update_status(finding_id, FindingStatus.VERIFIED.value)
    else:
        fix_repo.set_status(fix.id, FixStatus.FAILED_VERIFICATION.value)
        finding_repo.update_status(finding_id, FindingStatus.EXPLAINED.value)

    ver_out = _ver_data_to_out(ver_data)
    ver_repo.create(
        VerificationRecord(
            id=str(uuid.uuid4()),
            finding_id=finding_id,
            fix_id=fix.id,
            verdict=ver_out.verdict.value,
            resolved_json=json.dumps(ver_data.resolved_ids),
            still_open_json=json.dumps(ver_data.still_open_ids),
            new_findings_json=json.dumps([n.model_dump() for n in ver_out.new_findings]),
            patch_checks_json=ver_out.patch_checks.model_dump_json(),
            sha_before=ver_out.code_sha256_before,
            sha_after=ver_out.code_sha256_after,
            analyzers_json=json.dumps([a.model_dump() for a in ver_out.analyzers]),
            created_at=now,
        )
    )

    updated_findings = finding_repo.list_for_scan(user_id, scan.id)
    scan_repo.update_summary(scan.id, compute_summary(updated_findings).model_dump_json())
    return ver_out


def _locate_line_in_working_code(
    orig_lines: list[str],
    working_lines: list[str],
    orig_line: int,
    snippet: str,
) -> int | None:
    """Locate the current 1-based line number of an original finding in modified working_code."""
    target = ""
    if 1 <= orig_line <= len(orig_lines):
        target = orig_lines[orig_line - 1]
    elif snippet:
        target = snippet.splitlines()[0].rstrip("\r\n")
    if not target:
        return None

    exact_matches = [idx + 1 for idx, ln in enumerate(working_lines) if ln == target]
    if exact_matches:
        return min(exact_matches, key=lambda ln: abs(ln - orig_line))

    stripped = target.strip()
    if not stripped:
        return None
    stripped_matches = [idx + 1 for idx, ln in enumerate(working_lines) if ln.strip() == stripped]
    if stripped_matches:
        return min(stripped_matches, key=lambda ln: abs(ln - orig_line))
    return None


async def approve_all_fixes(
    user_id: str,
    scan_id: str,
    scan_repo: ScanRepository,
    finding_repo: FindingRepository,
    fix_repo: FixRepository,
    ver_repo: VerificationRepository,
) -> ApproveAllResponse:
    """Apply all proposed non-info fixes and verify in a single re-scan (with safe fallback)."""
    scan = scan_repo.get(user_id, scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)

    all_findings = finding_repo.list_for_scan(user_id, scan_id)
    eligible = [
        f
        for f in all_findings
        if f.severity != Severity.INFO.value and f.status == FindingStatus.FIX_PROPOSED.value
    ]
    if not eligible:
        return ApproveAllResponse(applied_count=0, resolved_count=0, failed_count=0, results=[])

    latest_fixes = fix_repo.list_latest_for_scan(scan_id)
    orig_lines = scan.code_text.splitlines()

    # Apply bottom-to-top so earlier line numbers stay aligned; relocate shifted diffs cleanly
    eligible_sorted = sorted(eligible, key=lambda x: x.line, reverse=True)
    working_code = scan.patched_code_text
    sha_before = sha256_text(working_code)

    applied_items: list[tuple[FindingRecord, FixRecord, PatchCheckResult]] = []
    rejected_items: list[tuple[FindingRecord, FixRecord, PatchCheckResult]] = []
    patched_orig_lines: set[int] = set()
    orig_line_to_working: dict[int, int] = {}

    for f in eligible_sorted:
        fix = latest_fixes.get(f.id)
        if fix is None:
            continue
        is_syntax_fix = f.rule_id.startswith("ERR-")
        checks, next_code = check_patch_safety(
            original_code=working_code,
            diff_text=fix.diff,
            target_line=f.line,
            target_end_line=f.end_line,
            strict_ai_checks=False,
            language=scan.language,
            allow_partial_syntax=is_syntax_fix,
        )
        applicable = (
            checks.partial_syntax_applicable() if is_syntax_fix else checks.verification_applicable
        )
        if applicable and next_code is not None:
            working_code = next_code
            patched_orig_lines.update(range(f.line, f.end_line + 1))
            orig_line_to_working[f.line] = f.line
            applied_items.append((f, fix, checks))
            continue

        # Relocate or check co-located line already fixed by another finding on the same line
        working_lines = working_code.splitlines()
        colocated = any(ln in patched_orig_lines for ln in range(f.line, f.end_line + 1))
        relocated_line = (
            orig_line_to_working.get(f.line)
            if colocated
            else _locate_line_in_working_code(orig_lines, working_lines, f.line, f.snippet)
        )
        if relocated_line is not None:
            relocated_norm = record_to_normalised(f)
            relocated_norm.line = relocated_line
            relocated_norm.end_line = relocated_line + max(0, f.end_line - f.line)
            tpl = propose_template_fix(relocated_norm, working_code)
            if tpl is not None:
                rel_checks, rel_next = check_patch_safety(
                    original_code=working_code,
                    diff_text=tpl.diff,
                    target_line=relocated_line,
                    target_end_line=relocated_norm.end_line,
                    strict_ai_checks=False,
                    language=scan.language,
                    allow_partial_syntax=is_syntax_fix,
                )
                rel_ok = (
                    rel_checks.partial_syntax_applicable()
                    if is_syntax_fix
                    else rel_checks.verification_applicable
                )
                if rel_ok and rel_next is not None:
                    working_code = rel_next
                    patched_orig_lines.update(range(f.line, f.end_line + 1))
                    orig_line_to_working[f.line] = relocated_line
                    applied_items.append((f, fix, rel_checks))
                    continue
            elif colocated:
                # Co-located patch already remediated this line; single rescan verifies outcome
                applied_items.append(
                    (
                        f,
                        fix,
                        PatchCheckResult(
                            applies_cleanly=True,
                            parses=True,
                            changed_line_ratio=0.0,
                            within_target_range=True,
                            imports_allowed=True,
                            no_banned_constructs=True,
                        ),
                    )
                )
                continue

        rejected_items.append((f, fix, checks))

    if applied_items:
        rescan_ctx = await build_detection_pipeline().run(
            ScanContext(
                raw_code=working_code,
                filename=scan.filename,
                language=scan.language,
                use_ai=False,
            )
        )
        orig_non_info_fps = {
            f.fingerprint for f in all_findings if f.severity != Severity.INFO.value
        }
        new_scan_fps = {
            nf.fingerprint for nf in rescan_ctx.findings if nf.severity != Severity.INFO
        }
        new_issues = [
            nf
            for nf in rescan_ctx.findings
            if nf.severity != Severity.INFO and nf.fingerprint not in orig_non_info_fps
        ]
        if any(f.rule_id.startswith("ERR-") for f, _, _ in applied_items):
            syntax_lines = {
                ln
                for f, _, _ in applied_items
                if f.rule_id.startswith("ERR-")
                for ln in range(f.line, f.end_line + 1)
            }
            new_issues = [
                nf
                for nf in new_issues
                if not nf.rule_id.startswith("ERR-") or nf.line in syntax_lines
            ]

        # If combined patches cleanly avoided introducing new issues, persist in bulk
        if not new_issues:
            now = datetime.now(UTC)
            sha_after = sha256_text(working_code)
            scan_repo.save_patched(scan.id, working_code, sha_after)

            analyzers_out = [
                AnalyzerRunOut(
                    name=a.name,
                    version=a.version,
                    ok=a.ok,
                    findings=a.findings_count,
                    ms=a.ms,
                )
                for a in rescan_ctx.analyzers
            ]
            analyzers_dump = json.dumps([a.model_dump() for a in analyzers_out])
            resolved_ids_all = [
                f.id
                for f in all_findings
                if f.severity != Severity.INFO.value and f.fingerprint not in new_scan_fps
            ]
            still_open_ids_all = [
                f.id
                for f in all_findings
                if f.severity != Severity.INFO.value and f.fingerprint in new_scan_fps
            ]
            resolved_json = json.dumps(resolved_ids_all)
            still_open_json = json.dumps(still_open_ids_all)

            verified_finding_ids = [
                f.id
                for f in all_findings
                if (
                    f.severity != Severity.INFO.value
                    and f.fingerprint not in new_scan_fps
                    and f.status != FindingStatus.FALSE_POSITIVE.value
                )
            ]

            results: list[VerificationOut] = []
            resolved_count = 0
            failed_count = 0
            applied_fix_ids: list[str] = []
            failed_fix_ids: list[str] = []
            explained_finding_ids: list[str] = []
            ver_records: list[VerificationRecord] = []

            for f, fix, checks in applied_items:
                is_resolved = f.fingerprint not in new_scan_fps
                verdict = Verdict.RESOLVED if is_resolved else Verdict.STILL_OPEN
                if is_resolved:
                    applied_fix_ids.append(fix.id)
                    if f.id not in verified_finding_ids:
                        verified_finding_ids.append(f.id)
                    resolved_count += 1
                else:
                    failed_fix_ids.append(fix.id)
                    explained_finding_ids.append(f.id)
                    failed_count += 1

                ver_out = VerificationOut(
                    finding_id=f.id,
                    verdict=verdict,
                    resolved=[VerificationFindingRef(finding_id=rid) for rid in resolved_ids_all],
                    still_open=[
                        VerificationFindingRef(finding_id=sid) for sid in still_open_ids_all
                    ],
                    new_findings=[],
                    patch_checks=PatchChecksOut(
                        applies_cleanly=checks.applies_cleanly,
                        parses=checks.parses,
                        changed_line_ratio=checks.changed_line_ratio,
                    ),
                    code_sha256_before=sha_before,
                    code_sha256_after=sha_after,
                    analyzers=analyzers_out,
                )
                ver_records.append(
                    VerificationRecord(
                        id=str(uuid.uuid4()),
                        finding_id=f.id,
                        fix_id=fix.id,
                        verdict=verdict.value,
                        resolved_json=resolved_json,
                        still_open_json=still_open_json,
                        new_findings_json="[]",
                        patch_checks_json=ver_out.patch_checks.model_dump_json(),
                        sha_before=sha_before,
                        sha_after=sha_after,
                        analyzers_json=analyzers_dump,
                        created_at=now,
                    )
                )
                results.append(ver_out)

            finding_repo.bulk_update_status(verified_finding_ids, FindingStatus.VERIFIED.value)
            finding_repo.bulk_update_status(explained_finding_ids, FindingStatus.EXPLAINED.value)
            fix_repo.bulk_set_status(applied_fix_ids, FixStatus.APPLIED.value, approved_at=now)
            fix_repo.bulk_set_status(failed_fix_ids, FixStatus.FAILED_VERIFICATION.value)
            ver_repo.bulk_create(ver_records)

            # Retry any genuinely unrelocatable custom patches sequentially
            for f, _fix, _checks in rejected_items:
                latest_f = finding_repo.get(user_id, f.id)
                if latest_f is None or latest_f.status != FindingStatus.FIX_PROPOSED.value:
                    continue
                ver = await approve_and_verify_finding(
                    user_id=user_id,
                    finding_id=f.id,
                    custom_diff=None,
                    scan_repo=scan_repo,
                    finding_repo=finding_repo,
                    fix_repo=fix_repo,
                    ver_repo=ver_repo,
                )
                results.append(ver)
                if ver.verdict == Verdict.RESOLVED:
                    resolved_count += 1
                else:
                    failed_count += 1

            updated_findings = finding_repo.list_for_scan(user_id, scan.id)
            scan_repo.update_summary(scan.id, compute_summary(updated_findings).model_dump_json())
            return ApproveAllResponse(
                applied_count=len(results),
                resolved_count=resolved_count,
                failed_count=failed_count,
                results=results,
            )

    # Fallback: verify sequentially if combined patch introduced a new issue or failed
    results = []
    resolved_count = 0
    failed_count = 0
    for f in eligible:
        latest_f = finding_repo.get(user_id, f.id)
        if latest_f is None or latest_f.status != FindingStatus.FIX_PROPOSED.value:
            continue
        ver = await approve_and_verify_finding(
            user_id=user_id,
            finding_id=f.id,
            custom_diff=None,
            scan_repo=scan_repo,
            finding_repo=finding_repo,
            fix_repo=fix_repo,
            ver_repo=ver_repo,
        )
        results.append(ver)
        if ver.verdict == Verdict.RESOLVED:
            resolved_count += 1
        else:
            failed_count += 1

    return ApproveAllResponse(
        applied_count=len(results),
        resolved_count=resolved_count,
        failed_count=failed_count,
        results=results,
    )


async def regenerate_explanation(
    user_id: str,
    finding_id: str,
    scan_repo: ScanRepository,
    finding_repo: FindingRepository,
) -> tuple[ExplanationOut, ImpactOut]:
    """Re-run explanation service for one finding."""
    finding = finding_repo.get(user_id, finding_id)
    if finding is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    scan = scan_repo.get(user_id, finding.scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)
    norm = record_to_normalised(finding)
    exp, imp = await ExplainService().explain_one(norm, scan.code_text, use_ai=True)
    exp_dict = {
        "what": exp.what,
        "why_it_matters": exp.why_it_matters,
        "how_exploited": exp.how_exploited,
        "how_to_fix": exp.how_to_fix,
        "source": exp.source.value,
    }
    imp_dict = {
        "who_is_affected": imp.who_is_affected,
        "level": imp.level,
        "story": imp.story,
    }
    finding_repo.save_explanation_and_impact(finding_id, json.dumps(exp_dict), json.dumps(imp_dict))
    return ExplanationOut.model_validate(exp_dict), ImpactOut.model_validate(imp_dict)


async def regenerate_fix_proposal(
    user_id: str,
    finding_id: str,
    scan_repo: ScanRepository,
    finding_repo: FindingRepository,
    fix_repo: FixRepository,
) -> FixOut:
    """Regenerate fix proposal for one finding."""
    finding = finding_repo.get(user_id, finding_id)
    if finding is None:
        raise AppError("NOT_FOUND", "Finding not found", 404)
    scan = scan_repo.get(user_id, finding.scan_id)
    if scan is None:
        raise AppError("NOT_FOUND", "Scan not found", 404)

    norm = record_to_normalised(finding)
    proposal = await RemediateService().propose_fix(
        norm, scan.patched_code_text, use_ai=True, prefer_ai=True
    )
    if proposal is None:
        raise AppError("NO_FIX", "No automated fix available; apply manual guidance", 409)

    fix_rec = fix_repo.create(
        FixRecord(
            id=str(uuid.uuid4()),
            finding_id=finding_id,
            diff=proposal.diff,
            reasoning_json=json.dumps(proposal.reasoning),
            source=proposal.source,
            status=FixStatus.PROPOSED.value,
            checks_json=json.dumps(proposal.checks),
            created_at=datetime.now(UTC),
        )
    )
    if finding.status in {FindingStatus.EXPLAINED.value, FindingStatus.STILL_OPEN.value}:
        finding_repo.update_status(finding_id, FindingStatus.FIX_PROPOSED.value)

    return FixOut(
        id=fix_rec.id,
        diff=fix_rec.diff,
        reasoning=proposal.reasoning,
        source=Source(fix_rec.source),
        status=FixStatus(fix_rec.status),
    )
