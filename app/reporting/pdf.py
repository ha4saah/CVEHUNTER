"""Professional executive PDF report generator built with ReportLab."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.reporting.html import _build_executive_summary

# CVEHUNTER Palette
NAVY = colors.HexColor("#0B0F17")
SLATE = colors.HexColor("#1B2433")
BURGUNDY = colors.HexColor("#9F1239")
CRIMSON = colors.HexColor("#BE123C")
TEXT_DARK = colors.HexColor("#111827")
TEXT_MUTED = colors.HexColor("#4B5563")
BORDER_LIGHT = colors.HexColor("#D1D5DB")
ROW_ALT = colors.HexColor("#F8FAFC")

SEV_COLORS = {
    "CRITICAL": colors.HexColor("#DC2626"),
    "HIGH": colors.HexColor("#EA580C"),
    "MEDIUM": colors.HexColor("#CA8A04"),
    "LOW": colors.HexColor("#16A34A"),
    "NONE": colors.HexColor("#64748B"),
    "UNKNOWN": colors.HexColor("#64748B"),
}


def _draw_cover_page(canvas, doc, title: str, session: dict[str, Any], metadata: dict[str, Any]) -> None:
    width, height = letter
    canvas.saveState()
    # Full dark navy cover background
    canvas.setFillColor(NAVY)
    canvas.rect(0, 0, width, height, fill=1, stroke=0)

    # Left burgundy vertical accent stripe
    canvas.setFillColor(BURGUNDY)
    canvas.rect(0, 0, 0.28 * inch, height, fill=1, stroke=0)

    # Subtle header band
    canvas.setFillColor(SLATE)
    canvas.rect(0.28 * inch, height - 1.25 * inch, width - 0.28 * inch, 1.25 * inch, fill=1, stroke=0)

    # Wordmark
    canvas.setFillColor(colors.HexColor("#FB7185"))
    canvas.setFont("Helvetica-Bold", 14)
    canvas.drawString(0.85 * inch, height - 0.72 * inch, "CVEHUNTER")
    canvas.setFillColor(colors.HexColor("#94A3B8"))
    canvas.setFont("Helvetica", 9)
    canvas.drawString(0.85 * inch, height - 0.94 * inch, "VULNERABILITY INTELLIGENCE & ASSESSMENT FRAMEWORK")

    # Report Title
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 26)
    words = title.split()
    lines: list[str] = []
    cur = ""
    for w in words:
        candidate = (cur + " " + w).strip()
        if len(candidate) <= 32:
            cur = candidate
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    y = height - 2.6 * inch
    for line in lines[:4]:
        canvas.drawString(0.85 * inch, y, line)
        y -= 0.44 * inch

    # Accent divider
    canvas.setFillColor(CRIMSON)
    canvas.rect(0.85 * inch, y - 0.12 * inch, 2.2 * inch, 0.06 * inch, fill=1, stroke=0)

    canvas.setFillColor(colors.HexColor("#CBD5E1"))
    canvas.setFont("Helvetica", 12)
    canvas.drawString(0.85 * inch, y - 0.55 * inch, "Research. Detect. Assess. Remediate.")

    # Metadata block
    meta_rows = [
        ("Assessment Session", str(session.get("name") or "")),
        ("Target", str(session.get("target") or "local")),
        ("Operating System", str(session.get("os_info") or "Not specified")),
        ("Prepared By", str(metadata.get("author") or "Security Analyst")),
        ("Organization", str(metadata.get("organization") or "Independent Assessment")),
        ("Assessment Date", str(session.get("created_at") or "")[:19].replace("T", " ") + " UTC"),
        ("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
    ]
    my = 3.2 * inch
    canvas.setStrokeColor(colors.HexColor("#243044"))
    canvas.setFillColor(colors.HexColor("#111827"))
    canvas.roundRect(0.85 * inch, 0.9 * inch, width - 1.55 * inch, 2.55 * inch, 6, fill=1, stroke=1)
    for label, val in meta_rows:
        canvas.setFillColor(colors.HexColor("#94A3B8"))
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(1.1 * inch, my, label.upper())
        canvas.setFillColor(colors.HexColor("#E5E9F0"))
        canvas.setFont("Helvetica", 10)
        canvas.drawString(2.9 * inch, my, val[:58])
        my -= 0.32 * inch

    canvas.restoreState()


def _draw_body_chrome(canvas, doc) -> None:
    width, height = letter
    canvas.saveState()
    canvas.setStrokeColor(BORDER_LIGHT)
    canvas.setLineWidth(0.6)
    canvas.line(0.65 * inch, height - 0.52 * inch, width - 0.65 * inch, height - 0.52 * inch)
    canvas.setFillColor(BURGUNDY)
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawString(0.65 * inch, height - 0.42 * inch, "CVEHUNTER")
    canvas.setFillColor(TEXT_MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(width - 0.65 * inch, height - 0.42 * inch, "Vulnerability Assessment Report")

    canvas.line(0.65 * inch, 0.55 * inch, width - 0.65 * inch, 0.55 * inch)
    canvas.drawString(0.65 * inch, 0.38 * inch, "CONFIDENTIAL — Authorized Security Assessment Use Only")
    canvas.drawRightString(width - 0.65 * inch, 0.38 * inch, f"Page {doc.page}")
    canvas.restoreState()


def _build_severity_chart(summary: dict[str, Any]) -> Drawing:
    drawing = Drawing(480, 175)
    drawing.add(Rect(0, 0, 480, 175, fillColor=colors.HexColor("#F8FAFC"), strokeColor=BORDER_LIGHT, strokeWidth=0.6))
    drawing.add(String(14, 154, "Vulnerability Severity Distribution", fontName="Helvetica-Bold", fontSize=10, fillColor=TEXT_DARK))

    values = [
        int(summary.get("critical", 0)),
        int(summary.get("high", 0)),
        int(summary.get("medium", 0)),
        int(summary.get("low", 0)),
    ]
    bc = VerticalBarChart()
    bc.x = 45
    bc.y = 26
    bc.height = 112
    bc.width = 405
    bc.data = [values]
    bc.categoryAxis.categoryNames = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    bc.categoryAxis.labels.fontSize = 8
    bc.categoryAxis.labels.fontName = "Helvetica-Bold"
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueMax = max(max(values), 4) + 1
    bc.valueAxis.valueStep = max(1, (bc.valueAxis.valueMax // 5))
    bc.valueAxis.labels.fontSize = 8
    bc.bars[0].fillColor = BURGUNDY
    bc.bars[(0, 0)].fillColor = SEV_COLORS["CRITICAL"]
    bc.bars[(0, 1)].fillColor = SEV_COLORS["HIGH"]
    bc.bars[(0, 2)].fillColor = SEV_COLORS["MEDIUM"]
    bc.bars[(0, 3)].fillColor = SEV_COLORS["LOW"]
    bc.barLabelFormat = "%d"
    bc.barLabels.nudge = 6
    bc.barLabels.fontSize = 8
    bc.barLabels.fontName = "Helvetica-Bold"
    drawing.add(bc)
    return drawing


def generate_pdf_report(bundle: dict[str, Any], output_path: Path) -> Path:
    session = bundle["session"]
    metadata = bundle.get("metadata") or {}
    findings = session.get("findings") or []
    verifications = session.get("verifications") or []
    cve_details = bundle.get("cve_details") or {}

    title = metadata.get("title") or f"Security Assessment: {session['name']}"

    summary = {
        "items_assessed": session.get("summary", {}).get("items_assessed", len(session.get("inventory", []))),
        "cves_evaluated": session.get("summary", {}).get("cves_evaluated", 0),
        "total_findings": len(findings),
        "confirmed_affected": sum(1 for f in findings if f.get("match_status") == "confirmed_affected"),
        "potentially_affected": sum(1 for f in findings if f.get("match_status") == "potentially_affected"),
        "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL" and f.get("match_status") != "not_affected"),
        "high": sum(1 for f in findings if f.get("severity") == "HIGH" and f.get("match_status") != "not_affected"),
        "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM" and f.get("match_status") != "not_affected"),
        "low": sum(1 for f in findings if f.get("severity") == "LOW" and f.get("match_status") != "not_affected"),
        "kev_count": sum(1 for f in findings if f.get("is_kev") and f.get("match_status") != "not_affected"),
    }

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=15, textColor=NAVY, spaceBefore=14, spaceAfter=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, textColor=BURGUNDY, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9, leading=13, textColor=TEXT_DARK, spaceAfter=6)
    small = ParagraphStyle("Small", parent=styles["Normal"], fontSize=7.8, leading=10.5, textColor=TEXT_MUTED)
    mono = ParagraphStyle("Mono", parent=styles["Normal"], fontName="Courier", fontSize=7.3, leading=9.5, textColor=TEXT_DARK)

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.72 * inch,
        bottomMargin=0.72 * inch,
        title=title,
        author=metadata.get("author") or "CVEHUNTER",
    )

    story: list[Any] = [PageBreak()]

    # 1. Assessment Overview & Executive Summary
    story.append(Paragraph("1. Executive Summary", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BURGUNDY, spaceAfter=8))
    story.append(Paragraph(escape(_build_executive_summary(session, summary)), body))
    story.append(Spacer(1, 6))

    kpi_table = Table(
        [
            ["TOTAL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "CISA KEV"],
            [
                str(summary["total_findings"]),
                str(summary["critical"]),
                str(summary["high"]),
                str(summary["medium"]),
                str(summary["low"]),
                str(summary["kev_count"]),
            ],
        ],
        colWidths=[0.87 * inch] * 6,
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 1), (-1, 1), ROW_ALT),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 16),
                ("TEXTCOLOR", (1, 1), (1, 1), SEV_COLORS["CRITICAL"]),
                ("TEXTCOLOR", (2, 1), (2, 1), SEV_COLORS["HIGH"]),
                ("TEXTCOLOR", (3, 1), (3, 1), SEV_COLORS["MEDIUM"]),
                ("TEXTCOLOR", (4, 1), (4, 1), SEV_COLORS["LOW"]),
                ("TEXTCOLOR", (5, 1), (5, 1), BURGUNDY),
                ("BOX", (0, 0), (-1, -1), 0.7, BORDER_LIGHT),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER_LIGHT),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 14))

    # 2. Scope & Methodology
    story.append(Paragraph("2. Scope &amp; Methodology", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=6))
    scope_txt = metadata.get("scope") or f"Target: {session.get('target', 'local')} | OS: {session.get('os_info') or 'Not specified'}"
    meth_txt = metadata.get("methodology") or (
        "Inventory components are normalized to CPE 2.3 identifiers and evaluated against official NIST NVD, "
        "MITRE CVE v5.1, and CISA KEV metadata using inclusive/exclusive version-range boundaries. "
        "No autonomous exploitation or destructive payloads were executed."
    )
    story.append(Paragraph(f"<b>Scope:</b> {escape(scope_txt)}", body))
    story.append(Paragraph(f"<b>Methodology:</b> {escape(meth_txt)}", body))
    story.append(Spacer(1, 10))

    # 3. Severity Chart
    story.append(Paragraph("3. Vulnerability Statistics", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=8))
    story.append(_build_severity_chart(summary))
    story.append(Spacer(1, 12))

    # 4. Findings by Severity
    story.append(Paragraph("4. Detailed Findings &amp; CVSS Analysis", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=6))

    all_refs: list[str] = []
    if not findings:
        story.append(
            Paragraph(
                "No vulnerability findings were recorded in this assessment session. "
                "CVEHUNTER does not insert fabricated or placeholder findings.",
                body,
            )
        )
    else:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"):
            grp = [f for f in findings if str(f.get("severity") or "UNKNOWN").upper() == sev]
            if not grp:
                continue
            story.append(Paragraph(f"{sev} Severity Findings ({len(grp)})", h2))
            for f in grp:
                cid = str(f.get("cve_id") or "")
                det = cve_details.get(cid, {})
                score_str = f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "N/A"
                kev_flag = "  [CISA KEV]" if f.get("is_kev") else ""
                header_tbl = Table(
                    [[
                        Paragraph(
                            f"<b>{escape(cid)}</b> — {escape(str(f.get('product') or ''))} "
                            f"{escape(str(f.get('installed_version') or ''))}{escape(kev_flag)}",
                            ParagraphStyle("FH", parent=body, fontSize=9.2, textColor=colors.white, spaceAfter=0),
                        ),
                        Paragraph(
                            f"<b>{sev} {score_str}</b>",
                            ParagraphStyle("FS", parent=body, fontSize=8.5, alignment=2, textColor=colors.white, spaceAfter=0),
                        ),
                    ]],
                    colWidths=[5.9 * inch, 1.3 * inch],
                )
                header_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), SEV_COLORS.get(sev, NAVY)),
                            ("TOPPADDING", (0, 0), (-1, -1), 5),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                            ("LEFTPADDING", (0, 0), (-1, -1), 8),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ]
                    )
                )
                story.append(header_tbl)

                detail_lines = [
                    f"<b>Match Status:</b> {escape(str(f.get('match_status') or '').replace('_', ' '))}  |  "
                    f"<b>Fixed Version:</b> {escape(str(f.get('fixed_version') or 'Not listed'))}  |  "
                    f"<b>Remediation Status:</b> {escape(str(f.get('remediation_status') or 'open'))}",
                ]
                vec = f.get("cvss_vector") or det.get("cvss_vector") or ""
                if vec:
                    detail_lines.append(f"<b>CVSS Vector:</b> <font name='Courier'>{escape(vec)}</font>")
                if det.get("description"):
                    detail_lines.append(f"<b>Description:</b> {escape(str(det['description'])[:700])}")
                detail_lines.append(f"<b>Match Rationale:</b> {escape(str(f.get('explanation') or ''))}")
                if f.get("remediation"):
                    detail_lines.append(f"<b>Remediation:</b> {escape(str(f['remediation']))}")
                if f.get("notes"):
                    detail_lines.append(f"<b>Analyst Notes:</b> {escape(str(f['notes']))}")

                body_tbl = Table(
                    [[Paragraph("<br/>".join(detail_lines), ParagraphStyle("FB", parent=body, fontSize=8.2, leading=11.5))]],
                    colWidths=[7.2 * inch],
                )
                body_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), ROW_ALT),
                            ("BOX", (0, 0), (-1, -1), 0.5, BORDER_LIGHT),
                            ("TOPPADDING", (0, 0), (-1, -1), 6),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                            ("LEFTPADDING", (0, 0), (-1, -1), 8),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ]
                    )
                )
                story.append(body_tbl)
                story.append(Spacer(1, 8))

                for r in (det.get("references") or [])[:4]:
                    u = r.get("url")
                    if u and u not in all_refs:
                        all_refs.append(u)

    # 5. Verification Evidence
    story.append(Paragraph("5. Safe Verification Evidence", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=6))
    if not verifications:
        story.append(Paragraph("No active verification checks were attached to this assessment.", body))
    else:
        v_rows = [["Target", "Check", "Result", "Confidence", "Observation"]]
        for v in verifications[:40]:
            v_rows.append(
                [
                    Paragraph(escape(str(v.get("target") or "")), mono),
                    Paragraph(escape(str(v.get("check_type") or "")), small),
                    Paragraph(escape(str(v.get("result") or "")), small),
                    Paragraph(escape(str(v.get("confidence") or "")), small),
                    Paragraph(escape(str(v.get("actual_observation") or "")[:160]), small),
                ]
            )
        vt = Table(v_rows, colWidths=[1.35 * inch, 1.3 * inch, 1.0 * inch, 0.75 * inch, 2.8 * inch], repeatRows=1)
        vt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(vt)
    story.append(Spacer(1, 10))

    # 6. References
    story.append(Paragraph("6. References", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=6))
    if not all_refs:
        story.append(Paragraph("No external references indexed for the findings in this report.", body))
    else:
        for idx, ref_url in enumerate(all_refs[:30], start=1):
            story.append(Paragraph(f"{idx}. {escape(ref_url)}", mono))
    story.append(Spacer(1, 10))

    # 7. Conclusion
    story.append(Paragraph("7. Assessment Conclusion", h1))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_LIGHT, spaceAfter=6))
    conclusion = metadata.get("conclusion") or (
        "Remediate CISA KEV-listed and confirmed Critical/High vulnerabilities immediately. "
        "Validate any distribution-packaged findings against OS vendor security trackers for backported patches, "
        "then repeat verification checks to confirm remediation."
    )
    story.append(Paragraph(escape(conclusion), body))

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_cover_page(c, d, title, session, metadata),
        onLaterPages=_draw_body_chrome,
    )
    return output_path
