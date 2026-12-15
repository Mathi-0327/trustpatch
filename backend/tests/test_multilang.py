"""Multi-language detection, explanation, fix, and verification tests."""

from pathlib import Path

import pytest
from app.domain.enums import Verdict
from app.fixes.templates import propose_template_fix
from app.fixes.verify import VerificationService
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_full_pipeline

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.mark.asyncio
async def test_javascript_sample_detect_fix_and_verify() -> None:
    """JS sample detects multiple classes and template fixes resolve them cleanly."""
    code = (SAMPLES_DIR / "vuln_api.js").read_text(encoding="utf-8")
    ctx = await build_full_pipeline().run(
        ScanContext(raw_code=code, filename="vuln_api.js", language="javascript", use_ai=False)
    )
    cwes = {f.cwe for f in ctx.findings}
    assert {
        "CWE-798",
        "CWE-89",
        "CWE-78",
        "CWE-95",
        "CWE-327",
        "CWE-330",
        "CWE-79",
        "CWE-295",
    }.issubset(cwes)

    eval_f = next(f for f in ctx.findings if f.cwe == "CWE-95")
    proposal = propose_template_fix(eval_f, ctx.code_text)
    assert proposal is not None
    assert "JSON.parse(" in proposal.diff

    ver = await VerificationService().verify_patch(
        original_code=ctx.code_text,
        diff_text=proposal.diff,
        target_finding_id="js-eval",
        target_finding=eval_f,
        existing_findings=[(f"js-{i}", f) for i, f in enumerate(ctx.findings)],
        filename="vuln_api.js",
        language="javascript",
    )
    assert ver.verdict == Verdict.RESOLVED


@pytest.mark.asyncio
async def test_go_and_c_samples_detect_and_verify() -> None:
    """Go and C samples detect expected CWEs and verify deterministic fixes."""
    go_code = (SAMPLES_DIR / "vuln_server.go").read_text(encoding="utf-8")
    go_ctx = await build_full_pipeline().run(
        ScanContext(raw_code=go_code, filename="vuln_server.go", language="auto", use_ai=False)
    )
    assert go_ctx.language == "go"
    assert {"CWE-798", "CWE-89", "CWE-78", "CWE-327", "CWE-295", "CWE-330"}.issubset(
        {f.cwe for f in go_ctx.findings}
    )

    tls_f = next(f for f in go_ctx.findings if f.cwe == "CWE-295")
    tls_fix = propose_template_fix(tls_f, go_ctx.code_text)
    assert tls_fix is not None
    ver_go = await VerificationService().verify_patch(
        original_code=go_ctx.code_text,
        diff_text=tls_fix.diff,
        target_finding_id="go-tls",
        target_finding=tls_f,
        existing_findings=[(f"go-{i}", f) for i, f in enumerate(go_ctx.findings)],
        filename="vuln_server.go",
        language="go",
    )
    assert ver_go.verdict == Verdict.RESOLVED

    c_code = (SAMPLES_DIR / "vuln_legacy.c").read_text(encoding="utf-8")
    c_ctx = await build_full_pipeline().run(
        ScanContext(raw_code=c_code, filename="vuln_legacy.c", language="auto", use_ai=False)
    )
    assert c_ctx.language == "c"
    assert {"CWE-798", "CWE-120", "CWE-78"}.issubset({f.cwe for f in c_ctx.findings})


@pytest.mark.asyncio
async def test_additional_languages_java_php_ruby_rust_shell() -> None:
    """Java, PHP, Ruby, Rust, and generic config files all scan deterministically."""
    cases = [
        (
            "App.java",
            "java",
            'String pw = "JavaSecret123!";\nMessageDigest.getInstance("MD5");\n',
            "CWE-327",
        ),
        (
            "index.php",
            "php",
            '<?php\n$q = "SELECT * FROM u WHERE id=" . $id;\necho $_GET["name"];\n',
            "CWE-79",
        ),
        ("app.rb", "ruby", 'TOKEN = "RubySecretToken123"\nMarshal.load(data)\n', "CWE-502"),
        ("main.rs", "rust", "fn main() {\n    unsafe { }\n}\n", "CWE-119"),
        ("deploy.sh", "shell", "#!/bin/bash\ncurl -k https://internal.example/api\n", "CWE-295"),
        ("config.txt", "other", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', "CWE-798"),
    ]
    pipeline = build_full_pipeline()
    for fname, lang, code, expected_cwe in cases:
        ctx = await pipeline.run(
            ScanContext(raw_code=code, filename=fname, language=lang, use_ai=False)
        )
        assert expected_cwe in {f.cwe for f in ctx.findings}, f"Missed {expected_cwe} for {lang}"
