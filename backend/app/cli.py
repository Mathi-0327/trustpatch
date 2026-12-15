"""CLI harness for scanning, fixing, and verifying files offline (Phase 1 & 2)."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from app.domain.enums import Severity
from app.fixes.templates import propose_template_fix
from app.fixes.verify import VerificationService
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_full_pipeline


async def _cmd_scan(file_path: Path, language: str = "auto") -> int:
    if not file_path.exists():
        print(json.dumps({"error": f"File not found: {file_path}"}))
        return 1
    code = file_path.read_text(encoding="utf-8", errors="replace")
    ctx = ScanContext(raw_code=code, filename=file_path.name, language=language, use_ai=False)
    ctx = await build_full_pipeline().run(ctx)

    output = {
        "filename": ctx.filename,
        "code_sha256": ctx.code_sha256,
        "warnings": ctx.warnings,
        "analyzers": [
            {
                "name": a.name,
                "version": a.version,
                "ok": a.ok,
                "findings_count": a.findings_count,
                "ms": a.ms,
            }
            for a in ctx.analyzers
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "source_tool": f.source_tool,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "line": f.line,
                "end_line": f.end_line,
                "title": f.title,
                "snippet": f.snippet,
                "fingerprint": f.fingerprint,
                "has_fix": f.fingerprint in ctx.fixes,
            }
            for f in ctx.findings
        ],
    }
    print(json.dumps(output, indent=2))
    return 0


async def _cmd_fix_and_verify(file_path: Path, verify: bool, language: str = "auto") -> int:
    if not file_path.exists():
        print(json.dumps({"error": f"File not found: {file_path}"}))
        return 1
    code = file_path.read_text(encoding="utf-8", errors="replace")
    ctx = ScanContext(raw_code=code, filename=file_path.name, language=language, use_ai=False)
    ctx = await build_full_pipeline().run(ctx)

    verifier = VerificationService()
    current_code = ctx.code_text
    results: list[dict[str, object]] = []
    resolved_count = 0

    for idx, finding in enumerate(ctx.findings):
        if finding.severity == Severity.INFO:
            continue
        # Re-detect line on current_code so sequential patches remain accurate
        sub_ctx = await build_full_pipeline().run(
            ScanContext(
                raw_code=current_code, filename=ctx.filename, language=ctx.language, use_ai=False
            )
        )
        matched = next(
            (f for f in sub_ctx.findings if f.fingerprint == finding.fingerprint),
            None,
        )
        if matched is None:
            resolved_count += 1
            results.append({"rule_id": finding.rule_id, "cwe": finding.cwe, "verdict": "resolved"})
            continue

        proposal = propose_template_fix(matched, current_code)
        if proposal is None:
            results.append(
                {"rule_id": finding.rule_id, "cwe": finding.cwe, "verdict": "no_template"}
            )
            continue

        if not verify:
            results.append(
                {
                    "rule_id": finding.rule_id,
                    "cwe": finding.cwe,
                    "diff": proposal.diff,
                }
            )
            continue

        existing = [(f"f-{i}", f) for i, f in enumerate(sub_ctx.findings)]
        ver = await verifier.verify_patch(
            original_code=current_code,
            diff_text=proposal.diff,
            target_finding_id=f"f-{idx}",
            target_finding=matched,
            existing_findings=existing,
            filename=ctx.filename,
            language=ctx.language,
        )
        if ver.verdict.value == "resolved" and ver.patched_code is not None:
            current_code = ver.patched_code
            resolved_count += 1
        results.append(
            {
                "rule_id": finding.rule_id,
                "cwe": finding.cwe,
                "verdict": ver.verdict.value,
            }
        )

    print(
        json.dumps(
            {
                "filename": ctx.filename,
                "resolved_count": resolved_count,
                "results": results,
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(prog="trustpatch", description="TrustPatch CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_txt in (
        ("scan", "Run static analysis on a source file"),
        ("fix", "Generate deterministic diffs for findings"),
        ("verify", "Apply fixes to a copy and verify via re-scan"),
    ):
        p = sub.add_parser(cmd_name, help=help_txt)
        p.add_argument("file", type=Path, help="Path to source file")
        p.add_argument("--lang", default="auto", help="Language (default: auto)")

    args = parser.parse_args(argv)
    if args.command == "scan":
        return asyncio.run(_cmd_scan(args.file, args.lang))
    if args.command == "fix":
        return asyncio.run(_cmd_fix_and_verify(args.file, verify=False, language=args.lang))
    if args.command == "verify":
        return asyncio.run(_cmd_fix_and_verify(args.file, verify=True, language=args.lang))
    return 1


if __name__ == "__main__":
    sys.exit(main())
