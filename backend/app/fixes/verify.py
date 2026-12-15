"""Verification service: applies approved patch to a copy and re-runs analyzers."""

import hashlib
from dataclasses import dataclass

from app.domain.enums import Severity, Verdict
from app.domain.models import AnalyzerResult, NormalisedFinding
from app.fixes.patcher import PatchCheckResult, check_patch_safety
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_detection_pipeline


@dataclass(slots=True)
class VerificationResultData:
    """Full outcome of verifying a patch on a copy of the code."""

    finding_id: str
    verdict: Verdict
    resolved_ids: list[str]
    still_open_ids: list[str]
    new_findings: list[NormalisedFinding]
    patch_checks: PatchCheckResult
    code_sha256_before: str
    code_sha256_after: str
    analyzers: list[AnalyzerResult]
    patched_code: str | None


class VerificationService:
    """Applies a unified diff to a copy and compares static analysis fingerprints."""

    async def verify_patch(
        self,
        original_code: str,
        diff_text: str,
        target_finding_id: str,
        target_finding: NormalisedFinding,
        existing_findings: list[tuple[str, NormalisedFinding]],
        filename: str,
        language: str,
    ) -> VerificationResultData:
        """Verify patch cleanly without mutating the original source string."""
        sha_before = hashlib.sha256(original_code.encode("utf-8")).hexdigest()

        is_syntax_fix = target_finding.rule_id.startswith("ERR-")
        checks, patched_code = check_patch_safety(
            original_code=original_code,
            diff_text=diff_text,
            target_line=target_finding.line,
            target_end_line=target_finding.end_line,
            strict_ai_checks=False,  # Allow verification to catch unsafe edits like eval->exec
            language=language,
            allow_partial_syntax=is_syntax_fix,
        )

        applicable = (
            checks.partial_syntax_applicable() if is_syntax_fix else checks.verification_applicable
        )
        if not applicable or patched_code is None:
            return VerificationResultData(
                finding_id=target_finding_id,
                verdict=Verdict.PATCH_REJECTED,
                resolved_ids=[],
                still_open_ids=[target_finding_id],
                new_findings=[],
                patch_checks=checks,
                code_sha256_before=sha_before,
                code_sha256_after=sha_before,
                analyzers=[],
                patched_code=None,
            )

        sha_after = hashlib.sha256(patched_code.encode("utf-8")).hexdigest()
        rescan_ctx = ScanContext(
            raw_code=patched_code,
            filename=filename,
            language=language,
            use_ai=False,
        )
        rescan_ctx = await build_detection_pipeline().run(rescan_ctx)

        include_info = target_finding.severity == Severity.INFO
        orig_non_info_fps = {
            f.fingerprint
            for _, f in existing_findings
            if f.severity != Severity.INFO or f.fingerprint == target_finding.fingerprint
        }
        new_scan_fps = {
            f.fingerprint
            for f in rescan_ctx.findings
            if f.severity != Severity.INFO or include_info
        }

        new_issues = [
            f
            for f in rescan_ctx.findings
            if f.severity != Severity.INFO and f.fingerprint not in orig_non_info_fps
        ]
        if is_syntax_fix:
            # Fixing an early syntax/bracket/string error unblocks parsing on untouched
            # downstream lines and may uncover pre-existing bugs there. Only flag new
            # security findings or new syntax errors introduced on the edited line range.
            edited_lines = range(target_finding.line, target_finding.end_line + 1)
            new_issues = [
                f
                for f in new_issues
                if not f.rule_id.startswith("ERR-") or f.line in edited_lines
            ]

        resolved_ids = [fid for fid, f in existing_findings if f.fingerprint not in new_scan_fps]
        still_open_ids = [fid for fid, f in existing_findings if f.fingerprint in new_scan_fps]

        target_resolved = target_finding.fingerprint not in new_scan_fps
        if new_issues:
            verdict = Verdict.NEW_ISSUE_INTRODUCED
        elif target_resolved:
            verdict = Verdict.RESOLVED
        else:
            verdict = Verdict.STILL_OPEN

        return VerificationResultData(
            finding_id=target_finding_id,
            verdict=verdict,
            resolved_ids=resolved_ids,
            still_open_ids=still_open_ids,
            new_findings=new_issues,
            patch_checks=checks,
            code_sha256_before=sha_before,
            code_sha256_after=sha_after,
            analyzers=rescan_ctx.analyzers,
            patched_code=patched_code,
        )
