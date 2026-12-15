"""Report generator producing executive-grade HTML, spacious multi-page PDF, and JSON."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.fonts import FontFace
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import get_settings
from app.domain.enums import FindingStatus
from app.domain.schemas import FindingOut, ScanOut

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


def _blocked_url_fetcher(url: str, timeout: int = 10, ssl_context: Any = None) -> dict[str, Any]:
    """Block all external network/file fetches inside WeasyPrint (Security T9)."""
    _ = (timeout, ssl_context)
    raise ValueError(f"Blocked external resource fetch in report PDF generation: {url}")


def _build_chart_bars(findings: list[FindingOut]) -> list[dict[str, Any]]:
    levels = ["critical", "high", "medium", "low", "info"]
    before_counts = {lvl: 0 for lvl in levels}
    after_counts = {lvl: 0 for lvl in levels}
    for f in findings:
        lvl = f.severity.value
        before_counts[lvl] = before_counts.get(lvl, 0) + 1
        if f.status not in {FindingStatus.VERIFIED, FindingStatus.FALSE_POSITIVE}:
            after_counts[lvl] = after_counts.get(lvl, 0) + 1

    max_val = max([1, *before_counts.values(), *after_counts.values()])
    max_width = 360
    bars: list[dict[str, Any]] = []
    for idx, lvl in enumerate(levels):
        bc = before_counts[lvl]
        ac = after_counts[lvl]
        bars.append(
            {
                "label": lvl.upper(),
                "y": 14 + idx * 34,
                "before_count": bc,
                "after_count": ac,
                "before_w": int((bc / max_val) * max_width) if bc else 2,
                "after_w": int((ac / max_val) * max_width) if ac else 2,
            }
        )
    return bars


def render_html_report(
    scan: ScanOut,
    findings: list[FindingOut],
    original_code: str = "",
    patched_code: str = "",
) -> str:
    """Render self-contained HTML report with Jinja2 autoescape enabled."""
    settings = get_settings()
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2", "xml"), default=True),
    )
    template = env.get_template("report.html.j2")
    syntax_error_count = sum(1 for f in findings if f.rule_id.startswith("ERR-"))
    security_count = len(findings) - syntax_error_count
    resolution_pct = (
        round((scan.summary.resolved / scan.summary.total) * 100)
        if scan.summary.total > 0
        else 100
    )
    return template.render(
        scan=scan,
        findings=findings,
        syntax_error_count=syntax_error_count,
        security_count=security_count,
        resolution_pct=resolution_pct,
        original_code=original_code,
        patched_code=patched_code,
        chart_bars=_build_chart_bars(findings),
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        app_version=settings.app_version,
        llm_provider=settings.llm_provider,
    )


def render_json_report(
    scan: ScanOut,
    findings: list[FindingOut],
    original_code: str = "",
    patched_code: str = "",
) -> str:
    """Render structured, machine-readable JSON v2.0 security audit report."""
    settings = get_settings()
    levels = ("critical", "high", "medium", "low", "info")
    syntax_cnt = sum(1 for f in findings if f.rule_id.startswith("ERR-"))
    security_cnt = len(findings) - syntax_cnt
    sev_before = {lvl: sum(1 for f in findings if f.severity.value == lvl) for lvl in levels}
    sev_after = {
        lvl: sum(
            1
            for f in findings
            if f.severity.value == lvl
            and f.status not in {FindingStatus.VERIFIED, FindingStatus.FALSE_POSITIVE}
        )
        for lvl in levels
    }
    verified_cnt = sum(1 for f in findings if f.status == FindingStatus.VERIFIED)
    fp_cnt = sum(1 for f in findings if f.status == FindingStatus.FALSE_POSITIVE)
    still_open_cnt = len(findings) - verified_cnt - fp_cnt
    resolution_pct = (
        round((scan.summary.resolved / scan.summary.total) * 100, 1)
        if scan.summary.total > 0
        else 100.0
    )

    payload: dict[str, Any] = {
        "report_version": "2.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "tool": {"name": "TrustPatch", "version": settings.app_version},
        "llm_provider": settings.llm_provider,
        "executive_summary": {
            "filename": scan.filename,
            "language": scan.language,
            "total_findings": scan.summary.total,
            "syntax_errors": syntax_cnt,
            "security_risks": security_cnt,
            "resolved_or_false_positive": scan.summary.resolved,
            "remaining_open": scan.summary.open,
            "resolution_rate_pct": resolution_pct,
            "severity_before": sev_before,
            "severity_after": sev_after,
        },
        "verification_summary": {
            "original_sha256": scan.code_sha256,
            "patched_sha256": scan.patched_sha256 or scan.code_sha256,
            "verified_resolved_count": verified_cnt,
            "false_positive_count": fp_cnt,
            "open_count": still_open_cnt,
            "analyzers_executed": [a.model_dump(mode="json") for a in scan.analyzers],
        },
        "scan": scan.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in findings],
        "scope_and_limitations": (
            "Static analysis checks syntax, AST patterns, and rule-based signatures without "
            "executing submitted code. It cannot replace a full penetration test or runtime "
            "test suite and may report false positives. AI explanations and patch suggestions "
            "are advisory only; detection and verification are deterministic and rule-based."
        ),
    }
    if patched_code and patched_code != original_code:
        payload["corrected_code"] = patched_code
    return json.dumps(payload, indent=2)


def _pdf_safe(text: str) -> str:
    """Sanitise text to Latin-1 for standard PDF core fonts."""
    return (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2022", "*")
        .replace("\u2192", "->")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


class _TrustPatchPdf(FPDF):
    """Spacious editorial PDF layout with TrustPatch header and page footer."""

    def __init__(self, filename: str) -> None:
        super().__init__()
        self.target_filename = _pdf_safe(filename)
        self.set_margins(14, 20, 14)
        self.alias_nb_pages()
        self.set_auto_page_break(auto=True, margin=18)

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_y(9)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(92, 92, 88)
        self.cell(
            0,
            6,
            f"TrustPatch Security Audit Report  |  {self.target_filename}",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_draw_color(226, 226, 221)
        self.line(14, 16, 196, 16)
        self.set_y(20)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_draw_color(226, 226, 221)
        self.line(14, self.get_y() - 1, 196, self.get_y() - 1)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120, 120, 115)
        self.cell(
            0,
            8,
            f"TrustPatch Static Code Intelligence  |  Page {self.page_no()} of {{nb}}",
            align="C",
        )


def _draw_section_heading(pdf: _TrustPatchPdf, number: str, title: str) -> None:
    """Render an editorial section heading with emerald left rule and bottom divider."""
    if pdf.get_y() > 245:
        pdf.add_page()
    pdf.ln(3)
    y = pdf.get_y()
    pdf.set_fill_color(4, 120, 87)
    pdf.rect(14, y + 1, 2.2, 6.5, style="F")
    pdf.set_x(19)
    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(20, 20, 19)
    pdf.cell(0, 8.5, _pdf_safe(f"{number}. {title}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(226, 226, 221)
    pdf.line(14, pdf.get_y() + 0.5, 196, pdf.get_y() + 0.5)
    pdf.ln(4)


def _draw_label_paragraph(pdf: _TrustPatchPdf, label: str, body: str) -> None:
    """Render a clearly separated subsection label + body paragraph."""
    if not body.strip():
        return
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(92, 92, 88)
    pdf.cell(0, 5, _pdf_safe(label.upper()), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9.2)
    pdf.set_text_color(20, 20, 19)
    pdf.multi_cell(0, 5.2, _pdf_safe(body), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2.2)


def _render_fpdf_report(
    scan: ScanOut,
    findings: list[FindingOut],
    original_code: str = "",
    patched_code: str = "",
) -> bytes:
    """Generate a spacious, structured multi-page executive PDF report using fpdf2."""
    settings = get_settings()
    pdf = _TrustPatchPdf(scan.filename)
    pdf.add_page()

    content_w = 182.0  # 210 - 14 - 14
    syntax_cnt = sum(1 for f in findings if f.rule_id.startswith("ERR-"))
    sec_cnt = len(findings) - syntax_cnt
    resolution_pct = (
        round((scan.summary.resolved / scan.summary.total) * 100)
        if scan.summary.total > 0
        else 100
    )

    # ---- Cover Header Block ----
    pdf.set_fill_color(4, 120, 87)
    pdf.rect(14, 14, content_w, 2.2, style="F")
    pdf.set_fill_color(20, 20, 19)
    pdf.rect(14, 16.2, content_w, 29, style="F")

    pdf.set_xy(20, 20)
    pdf.set_font("Helvetica", "B", 17)
    pdf.set_text_color(250, 250, 249)
    pdf.cell(125, 8, _pdf_safe("TrustPatch Security Audit Report"))

    # Status pill on cover header
    if scan.summary.open == 0:
        pdf.set_fill_color(16, 185, 129)
        pdf.set_text_color(9, 9, 11)
        badge_txt = "ALL ISSUES RESOLVED"
    else:
        pdf.set_fill_color(220, 38, 38)
        pdf.set_text_color(255, 255, 255)
        badge_txt = f"{scan.summary.open} ISSUE(S) OPEN"
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(45, 7, _pdf_safe(badge_txt), align="C", fill=True, new_x="LMARGIN", new_y="NEXT")

    pdf.set_x(20)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(212, 212, 216)
    pdf.cell(
        0,
        6,
        _pdf_safe("Deterministic Static Analysis  |  Plain-Language Remediation  |  Re-Scan Proof"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_x(20)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(161, 161, 170)
    pdf.cell(
        0,
        5.5,
        _pdf_safe(
            f"Target: {scan.filename} ({scan.language})   |   "
            f"Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}   |   "
            f"TrustPatch v{settings.app_version}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_y(51)

    # ---- 1. Scan Metadata & Cryptographic Integrity ----
    _draw_section_heading(pdf, "1", "Scan Metadata & Cryptographic Integrity")
    analyzers_str = ", ".join(f"{a.name} ({a.version})" for a in scan.analyzers) or "built-in"
    meta_rows = [
        ("Target File", f"{scan.filename} ({scan.language})"),
        ("Scan Identifier", scan.id),
        ("Analyzers Executed", analyzers_str),
        ("AI Advisory Mode", f"{settings.llm_provider} (explanations only; rules detect)"),
        ("Original SHA-256", scan.code_sha256),
        ("Patched SHA-256", scan.patched_sha256 or scan.code_sha256),
    ]
    pdf.set_font("Helvetica", "", 8.8)
    with pdf.table(
        col_widths=(44, 138),
        borders_layout="HORIZONTAL_LINES",
        line_height=5.5,
        padding=2.2,
    ) as tbl:
        for k, v in meta_rows:
            row = tbl.row()
            row.cell(_pdf_safe(k), style=FontFace(emphasis="BOLD", color=(92, 92, 88)))
            row.cell(
                _pdf_safe(v),
                style=FontFace(family="Courier", size_pt=8.2, color=(20, 20, 19)),
            )
    pdf.ln(4)

    # ---- 2. Executive Summary & Severity Chart ----
    _draw_section_heading(pdf, "2", "Executive Summary & Remediation Posture")
    kpis = [
        ("TOTAL FINDINGS", str(scan.summary.total), (20, 20, 19)),
        ("SYNTAX ERRORS", str(syntax_cnt), (220, 38, 38)),
        ("SECURITY RISKS", str(sec_cnt), (234, 88, 12)),
        ("RESOLVED", f"{scan.summary.resolved} ({resolution_pct}%)", (4, 120, 87)),
        ("REMAINING OPEN", str(scan.summary.open), (202, 138, 4)),
    ]
    card_gap = 3.0
    card_w = (content_w - card_gap * 4) / 5
    card_y = pdf.get_y()
    for i, (lbl, val, accent) in enumerate(kpis):
        cx = 14 + i * (card_w + card_gap)
        pdf.set_fill_color(247, 247, 245)
        pdf.set_draw_color(226, 226, 221)
        pdf.rect(cx, card_y, card_w, 19, style="DF")
        pdf.set_fill_color(*accent)
        pdf.rect(cx, card_y, card_w, 1.5, style="F")

        pdf.set_xy(cx + 2, card_y + 3.2)
        pdf.set_font("Helvetica", "B", 6.8)
        pdf.set_text_color(92, 92, 88)
        pdf.cell(card_w - 4, 4, _pdf_safe(lbl))

        pdf.set_xy(cx + 2, card_y + 9)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(*accent)
        pdf.cell(card_w - 4, 7, _pdf_safe(val))

    pdf.set_y(card_y + 24)

    # Vector Before vs After Severity Chart
    bars = _build_chart_bars(findings)
    chart_y = pdf.get_y()
    pdf.set_fill_color(250, 250, 249)
    pdf.set_draw_color(226, 226, 221)
    pdf.rect(14, chart_y, content_w, 52, style="DF")

    pdf.set_xy(18, chart_y + 3)
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(20, 20, 19)
    pdf.cell(85, 5, "Before vs After Remediation by Severity")
    pdf.set_fill_color(220, 38, 38)
    pdf.rect(128, chart_y + 4.2, 3.5, 3.5, style="F")
    pdf.set_xy(133, chart_y + 3)
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(92, 92, 88)
    pdf.cell(22, 5, "Before")
    pdf.set_fill_color(4, 120, 87)
    pdf.rect(158, chart_y + 4.2, 3.5, 3.5, style="F")
    pdf.set_xy(163, chart_y + 3)
    pdf.cell(24, 5, "After (Open)")

    max_cnt = max([1, *(b["before_count"] for b in bars), *(b["after_count"] for b in bars)])
    bar_max_mm = 112.0
    for idx, bar in enumerate(bars):
        row_y = chart_y + 11 + idx * 7.6
        pdf.set_xy(18, row_y + 0.5)
        pdf.set_font("Helvetica", "B", 7.5)
        pdf.set_text_color(20, 20, 19)
        pdf.cell(22, 5, bar["label"])

        bw = max(1.5, (bar["before_count"] / max_cnt) * bar_max_mm) if bar["before_count"] else 1.5
        aw = max(1.5, (bar["after_count"] / max_cnt) * bar_max_mm) if bar["after_count"] else 1.5
        pdf.set_fill_color(220, 38, 38)
        pdf.rect(42, row_y + 0.5, bw, 2.8, style="F")
        pdf.set_fill_color(4, 120, 87)
        pdf.rect(42, row_y + 3.8, aw, 2.8, style="F")

        pdf.set_xy(158, row_y + 0.5)
        pdf.set_font("Courier", "", 7.5)
        pdf.set_text_color(92, 92, 88)
        pdf.cell(34, 5, f"{bar['before_count']} -> {bar['after_count']}")

    pdf.set_y(chart_y + 57)

    # ---- 3. Findings Summary Matrix ----
    _draw_section_heading(pdf, "3", f"Findings Summary Matrix ({len(findings)})")
    if not findings:
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(92, 92, 88)
        pdf.cell(
            0,
            7,
            "No syntax errors or security vulnerabilities were detected.",
            new_x="LMARGIN",
            new_y="NEXT",
        )
    else:
        hdr_style = FontFace(
            emphasis="BOLD",
            size_pt=8,
            color=(255, 255, 255),
            fill_color=(20, 20, 19),
        )
        with pdf.table(
            col_widths=(10, 14, 21, 35, 76, 26),
            headings_style=hdr_style,
            line_height=5.2,
            padding=2.2,
            borders_layout="HORIZONTAL_LINES",
            cell_fill_color=(247, 247, 245),
            cell_fill_mode="EVEN_ROWS",
        ) as tbl:
            hdr = tbl.row()
            for col_name in ("#", "Line", "Severity", "Rule / CWE", "Issue Description", "Status"):
                hdr.cell(col_name)
            for idx, f in enumerate(findings, start=1):
                tbl_row = tbl.row()
                tbl_row.cell(str(idx), style=FontFace(size_pt=8))
                tbl_row.cell(str(f.line), style=FontFace(family="Courier", size_pt=8))
                tbl_row.cell(
                    _pdf_safe(f.severity.value.upper()),
                    style=FontFace(emphasis="BOLD", size_pt=7.8),
                )
                tbl_row.cell(
                    _pdf_safe(f"{f.rule_id} / {f.cwe}"),
                    style=FontFace(family="Courier", size_pt=7.5),
                )
                tbl_row.cell(_pdf_safe(f.title), style=FontFace(size_pt=8.2))
                tbl_row.cell(
                    _pdf_safe(f.status.value.replace("_", " ")),
                    style=FontFace(size_pt=7.8),
                )
    pdf.ln(5)

    # ---- 4. Detailed Finding Dossiers ----
    _draw_section_heading(pdf, "4", "Detailed Findings, Explanations, Patches & Verification")

    sev_colors: dict[str, tuple[int, int, int]] = {
        "critical": (220, 38, 38),
        "high": (234, 88, 12),
        "medium": (202, 138, 4),
        "low": (113, 113, 122),
        "info": (138, 138, 132),
    }

    for idx, f in enumerate(findings, start=1):
        if pdf.get_y() > 215:
            pdf.add_page()

        sev_r, sev_g, sev_b = sev_colors.get(f.severity.value, (20, 20, 19))
        banner_y = pdf.get_y()
        pdf.set_fill_color(247, 247, 245)
        pdf.set_draw_color(226, 226, 221)
        pdf.rect(14, banner_y, content_w, 13, style="DF")
        pdf.set_fill_color(sev_r, sev_g, sev_b)
        pdf.rect(14, banner_y, 2.5, 13, style="F")

        pdf.set_xy(19, banner_y + 1.8)
        pdf.set_text_color(sev_r, sev_g, sev_b)
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(
            174,
            5,
            _pdf_safe(f"#{idx}  [{f.severity.value.upper()}]  {f.title}"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_x(19)
        pdf.set_text_color(92, 92, 88)
        pdf.set_font("Helvetica", "", 8)
        meta_line = (
            f"Line {f.line}  |  Rule: {f.rule_id}  |  {f.cwe}  |  "
            f"OWASP: {f.owasp}  |  Tool: {f.source_tool}  |  Status: {f.status.value.upper()}"
        )
        pdf.cell(0, 4.5, _pdf_safe(meta_line), new_x="LMARGIN", new_y="NEXT")
        pdf.set_y(max(pdf.get_y(), banner_y + 14.5))
        pdf.ln(1.5)

        if f.snippet:
            pdf.set_fill_color(250, 250, 249)
            pdf.set_draw_color(226, 226, 221)
            pdf.set_text_color(20, 20, 19)
            pdf.set_font("Courier", "", 8.2)
            pdf.multi_cell(
                0,
                4.8,
                _pdf_safe(f"Flagged code:\n{f.snippet}"),
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.ln(3)

        if f.explanation:
            _draw_label_paragraph(
                pdf,
                f"What Is Wrong ({f.explanation.source.value})",
                f.explanation.what,
            )
            _draw_label_paragraph(pdf, "Why It Matters", f.explanation.why_it_matters)
            _draw_label_paragraph(
                pdf,
                "How an Attacker Could Abuse It",
                f.explanation.how_exploited,
            )
            _draw_label_paragraph(pdf, "Recommended Remediation", f.explanation.how_to_fix)

        if f.impact:
            affected = ", ".join(f.impact.who_is_affected) or "application users"
            _draw_label_paragraph(
                pdf,
                f"Human & Business Impact ({f.impact.level.upper()} | Affects: {affected})",
                f.impact.story,
            )

        if f.fix:
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(92, 92, 88)
            patch_hdr = (
                f"PROPOSED / APPLIED PATCH ({f.fix.source.value.upper()}"
                f" | {f.fix.status.value.upper()})"
            )
            pdf.cell(
                0,
                5,
                _pdf_safe(patch_hdr),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_fill_color(250, 250, 249)
            pdf.set_draw_color(226, 226, 221)
            pdf.set_text_color(20, 20, 19)
            pdf.set_font("Courier", "", 7.8)
            pdf.multi_cell(
                0,
                4.4,
                _pdf_safe(f.fix.diff.strip()),
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
            )
            if f.fix.reasoning:
                pdf.ln(1.5)
                pdf.set_font("Helvetica", "", 8.5)
                pdf.set_text_color(60, 60, 56)
                for bullet in f.fix.reasoning:
                    pdf.multi_cell(
                        0,
                        4.8,
                        _pdf_safe(f"  * {bullet}"),
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )
            pdf.ln(2.5)

        if f.verification:
            ver = f.verification
            is_ok = ver.verdict.value == "resolved"
            pdf.set_fill_color(236, 253, 245) if is_ok else pdf.set_fill_color(254, 242, 242)
            pdf.set_draw_color(4, 120, 87) if is_ok else pdf.set_draw_color(220, 38, 38)
            pdf.set_text_color(20, 20, 19)
            pdf.set_font("Helvetica", "B", 8.5)
            ver_body = (
                f"VERIFICATION PROOF: {ver.verdict.value.upper()}  |  "
                f"Applies cleanly: {ver.patch_checks.applies_cleanly}  |  "
                f"Parses: {ver.patch_checks.parses}  |  "
                f"Changed lines: {ver.patch_checks.changed_line_ratio * 100:.1f}%\n"
                f"SHA-256: {ver.code_sha256_before[:16]}... -> "
                f"{ver.code_sha256_after[:16]}..."
            )
            pdf.multi_cell(
                0,
                5,
                _pdf_safe(ver_body),
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.ln(3)

        pdf.set_draw_color(226, 226, 221)
        pdf.line(14, pdf.get_y(), 196, pdf.get_y())
        pdf.ln(5)

    # ---- 5. Corrected Code Appendix ----
    if patched_code and patched_code != original_code:
        pdf.add_page()
        _draw_section_heading(pdf, "5", f"Corrected Code Appendix ({scan.filename})")
        pdf.set_fill_color(250, 250, 249)
        pdf.set_draw_color(226, 226, 221)
        pdf.set_text_color(20, 20, 19)
        pdf.set_font("Courier", "", 7.8)
        numbered = "\n".join(
            f"{idx:4d} | {ln}" for idx, ln in enumerate(patched_code.splitlines(), start=1)
        )
        pdf.multi_cell(
            0, 4.4, _pdf_safe(numbered), border=1, fill=True, new_x="LMARGIN", new_y="NEXT"
        )
        pdf.ln(4)

    # ---- 6. Scope & Limitations ----
    scope_num = "6" if (patched_code and patched_code != original_code) else "5"
    _draw_section_heading(pdf, scope_num, "Scope, Methodology & Limitations")
    pdf.set_fill_color(255, 251, 235)
    pdf.set_draw_color(217, 119, 6)
    pdf.set_text_color(120, 53, 15)
    pdf.set_font("Helvetica", "", 8.8)
    pdf.multi_cell(
        0,
        5,
        _pdf_safe(
            "TrustPatch performs deterministic static analysis without ever executing submitted "
            "code. Static analysis can detect syntax errors, known security anti-patterns, and "
            "AST vulnerabilities, but cannot replace runtime penetration testing or business-logic "
            "reviews and may produce false positives. AI explanations and fix suggestions are "
            "advisory only; detection and patch verification are deterministic and rule-based."
        ),
        border=1,
        fill=True,
        new_x="LMARGIN",
        new_y="NEXT",
    )

    return bytes(pdf.output())


def render_pdf_report(
    html_content: str,
    scan: ScanOut,
    findings: list[FindingOut],
    original_code: str = "",
    patched_code: str = "",
) -> bytes:
    """Render PDF via fpdf2 fast engine on low-CPU hosts, or WeasyPrint with blocked url_fetcher."""
    if get_settings().prefer_fast_pdf:
        return _render_fpdf_report(
            scan,
            findings,
            original_code=original_code,
            patched_code=patched_code,
        )
    try:
        from weasyprint import HTML  # type: ignore[import-not-found]

        pdf_bytes: bytes = HTML(
            string=html_content,
            url_fetcher=_blocked_url_fetcher,
        ).write_pdf()
        return pdf_bytes
    except (ImportError, OSError):
        return _render_fpdf_report(
            scan,
            findings,
            original_code=original_code,
            patched_code=patched_code,
        )


def write_report_artifact(
    report_id: str,
    fmt: str,
    scan: ScanOut,
    findings: list[FindingOut],
    original_code: str = "",
    patched_code: str = "",
) -> tuple[Path, str]:
    """Generate and persist a report artifact, returning (path, sha256)."""
    settings = get_settings()
    out_dir = settings.artifacts_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    if fmt == "html":
        content_bytes = render_html_report(
            scan, findings, original_code=original_code, patched_code=patched_code
        ).encode("utf-8")
    elif fmt == "json":
        content_bytes = render_json_report(
            scan, findings, original_code=original_code, patched_code=patched_code
        ).encode("utf-8")
    elif fmt == "pdf":
        html = render_html_report(
            scan, findings, original_code=original_code, patched_code=patched_code
        )
        content_bytes = render_pdf_report(
            html, scan, findings, original_code=original_code, patched_code=patched_code
        )
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    target = out_dir / f"{report_id}.{fmt}"
    target.write_bytes(content_bytes)
    digest = hashlib.sha256(content_bytes).hexdigest()
    return target, digest
