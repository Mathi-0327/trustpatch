"""Phase 2 tests: deterministic fixes, patch checks, verification, and bad-patch catch."""

import ast
from pathlib import Path

import pytest
from app.domain.enums import Severity, Verdict
from app.fixes.patcher import build_unified_diff, check_patch_safety
from app.fixes.templates import propose_template_fix
from app.fixes.verify import VerificationService
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_detection_pipeline, build_full_pipeline

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.mark.asyncio
async def test_all_template_fixes_resolve_vuln_app() -> None:
    """Applying template fixes sequentially resolves >= 6 classes and leaves 0 above info."""
    original_code = (SAMPLES_DIR / "vuln_app.py").read_text(encoding="utf-8")
    ctx = await build_full_pipeline().run(
        ScanContext(raw_code=original_code, filename="vuln_app.py", use_ai=False)
    )
    verifier = VerificationService()
    current_code = ctx.code_text
    resolved_cwes: set[str] = set()

    for idx, orig_finding in enumerate(ctx.findings):
        if orig_finding.severity == Severity.INFO:
            continue
        sub_ctx = await build_detection_pipeline().run(
            ScanContext(raw_code=current_code, filename="vuln_app.py", use_ai=False)
        )
        matched = next(
            (f for f in sub_ctx.findings if f.fingerprint == orig_finding.fingerprint),
            None,
        )
        if matched is None:
            resolved_cwes.add(orig_finding.cwe)
            continue

        proposal = propose_template_fix(matched, current_code)
        assert proposal is not None, f"Missing template fix for {matched.rule_id} ({matched.cwe})"

        existing = [(f"f-{i}", f) for i, f in enumerate(sub_ctx.findings)]
        ver = await verifier.verify_patch(
            original_code=current_code,
            diff_text=proposal.diff,
            target_finding_id=f"f-{idx}",
            target_finding=matched,
            existing_findings=existing,
            filename="vuln_app.py",
            language="python",
        )
        assert ver.verdict == Verdict.RESOLVED, (
            f"Expected RESOLVED for {matched.rule_id} L{matched.line}, got {ver.verdict} "
            f"(new={[(n.rule_id, n.line) for n in ver.new_findings]})"
        )
        assert ver.patched_code is not None
        current_code = ver.patched_code
        resolved_cwes.add(orig_finding.cwe)

    assert len(resolved_cwes) >= 6
    ast.parse(current_code)

    final_ctx = await build_detection_pipeline().run(
        ScanContext(raw_code=current_code, filename="vuln_app.py", use_ai=False)
    )
    above_info = [f for f in final_ctx.findings if f.severity != Severity.INFO]
    assert above_info == []


@pytest.mark.asyncio
async def test_bad_patch_eval_to_exec_introduces_new_issue() -> None:
    """Security T7 / Test 7: eval -> exec patch is flagged as new_issue_introduced (B102)."""
    original_code = (SAMPLES_DIR / "vuln_app.py").read_text(encoding="utf-8")
    ctx = await build_detection_pipeline().run(
        ScanContext(raw_code=original_code, filename="vuln_app.py", use_ai=False)
    )
    eval_finding = next(f for f in ctx.findings if f.rule_id == "B307")

    bad_code = original_code.replace(
        "    return str(eval(expr))                                  # CWE-95 eval injection",
        '    exec(expr)\n    return "ok"',
    )
    bad_diff = build_unified_diff(ctx.code_text, bad_code, "vuln_app.py")

    # Strict AI check rejects banned 'exec(' before proposal
    ai_checks, _ = check_patch_safety(
        ctx.code_text, bad_diff, eval_finding.line, eval_finding.end_line, strict_ai_checks=True
    )
    assert ai_checks.no_banned_constructs is False

    # Verification catches B102 as NEW_ISSUE_INTRODUCED
    verifier = VerificationService()
    existing = [(f"f-{i}", f) for i, f in enumerate(ctx.findings)]
    ver = await verifier.verify_patch(
        original_code=ctx.code_text,
        diff_text=bad_diff,
        target_finding_id="f-eval",
        target_finding=eval_finding,
        existing_findings=existing,
        filename="vuln_app.py",
        language="python",
    )
    assert ver.verdict == Verdict.NEW_ISSUE_INTRODUCED
    assert any(n.rule_id == "B102" for n in ver.new_findings)


@pytest.mark.asyncio
async def test_syntax_error_patch_is_rejected() -> None:
    """Patch producing invalid Python syntax returns patch_rejected."""
    code = "def calc(expr):\n    return eval(expr)\n"
    ctx = await build_detection_pipeline().run(ScanContext(raw_code=code, filename="c.py"))
    eval_f = next(f for f in ctx.findings if f.rule_id == "B307")
    broken = "def calc(expr):\n    return ast.literal_eval((\n"
    diff = build_unified_diff(ctx.code_text, broken, "c.py")

    ver = await VerificationService().verify_patch(
        original_code=ctx.code_text,
        diff_text=diff,
        target_finding_id="f-0",
        target_finding=eval_f,
        existing_findings=[("f-0", eval_f)],
        filename="c.py",
        language="python",
    )
    assert ver.verdict == Verdict.PATCH_REJECTED
    assert ver.patch_checks.parses is False


@pytest.mark.asyncio
async def test_line_shift_does_not_cause_false_resolved_or_new() -> None:
    """Adding an import at top preserves remaining finding fingerprints."""
    code = (
        "import hashlib\n"
        "\n"
        "def f1(expr):\n"
        "    return eval(expr)\n"
        "\n"
        "def f2(pw):\n"
        "    return hashlib.md5(pw.encode()).hexdigest()\n"
    )
    ctx = await build_detection_pipeline().run(ScanContext(raw_code=code, filename="shift.py"))
    eval_f = next(f for f in ctx.findings if f.rule_id == "B307")
    md5_f = next(f for f in ctx.findings if f.rule_id == "B324")

    proposal = propose_template_fix(eval_f, ctx.code_text)
    assert proposal is not None  # inserts 'import ast' at top, shifting f2 lines

    ver = await VerificationService().verify_patch(
        original_code=ctx.code_text,
        diff_text=proposal.diff,
        target_finding_id="f-eval",
        target_finding=eval_f,
        existing_findings=[("f-eval", eval_f), ("f-md5", md5_f)],
        filename="shift.py",
        language="python",
    )
    assert ver.verdict == Verdict.RESOLVED
    assert "f-eval" in ver.resolved_ids
    assert "f-md5" in ver.still_open_ids
    assert ver.new_findings == []
