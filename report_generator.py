"""
report_generator.py
Generates a professional PDF security report for scanned emails.
Uses ReportLab Platypus for full layout control.
"""

import os
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether,
)

import config

# ── Color palette ─────────────────────────────────────────────────────────────
C_DANGER   = colors.HexColor("#A32D2D")
C_WARN     = colors.HexColor("#854F0B")
C_SAFE     = colors.HexColor("#3B6D11")
C_UNKNOWN  = colors.HexColor("#5F5E5A")
C_DARK     = colors.HexColor("#1C1C1C")
C_MEDIUM   = colors.HexColor("#555555")
C_LIGHT    = colors.HexColor("#F1EFE8")
C_BORDER   = colors.HexColor("#D3D1C7")
C_HEADER   = colors.HexColor("#0C447C")
C_ACCENT   = colors.HexColor("#185FA5")

BG_DANGER  = colors.HexColor("#FCEBEB")
BG_WARN    = colors.HexColor("#FAEEDA")
BG_SAFE    = colors.HexColor("#EAF3DE")
BG_HEADER  = colors.HexColor("#042C53")


def _risk_color(risk: str):
    return {
        "DANGEROUS": C_DANGER,
        "SUSPICIOUS": C_WARN,
        "SAFE": C_SAFE,
    }.get(risk, C_UNKNOWN)


def _risk_bg(risk: str):
    return {
        "DANGEROUS": BG_DANGER,
        "SUSPICIOUS": BG_WARN,
        "SAFE": BG_SAFE,
    }.get(risk, C_LIGHT)


def _overall_risk(scan_results: list) -> str:
    for r in scan_results:
        if r.get("overall_risk") == "DANGEROUS":
            return "DANGEROUS"
    for r in scan_results:
        if r.get("overall_risk") == "SUSPICIOUS":
            return "SUSPICIOUS"
    return "SAFE"


# ── Style sheet ───────────────────────────────────────────────────────────────

def _build_styles():
    base = getSampleStyleSheet()

    styles = {
        "title": ParagraphStyle(
            "ReportTitle",
            fontName="Helvetica-Bold",
            fontSize=22,
            textColor=colors.white,
            alignment=TA_LEFT,
            leading=28,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            fontName="Helvetica",
            fontSize=11,
            textColor=colors.HexColor("#B5D4F4"),
            alignment=TA_LEFT,
            leading=16,
        ),
        "section": ParagraphStyle(
            "Section",
            fontName="Helvetica-Bold",
            fontSize=13,
            textColor=C_HEADER,
            spaceAfter=6,
            spaceBefore=14,
        ),
        "email_header": ParagraphStyle(
            "EmailHeader",
            fontName="Helvetica-Bold",
            fontSize=11,
            textColor=C_DARK,
        ),
        "body": ParagraphStyle(
            "Body",
            fontName="Helvetica",
            fontSize=9,
            textColor=C_MEDIUM,
            leading=14,
        ),
        "small": ParagraphStyle(
            "Small",
            fontName="Helvetica",
            fontSize=8,
            textColor=C_MEDIUM,
            leading=12,
        ),
        "risk_badge": ParagraphStyle(
            "RiskBadge",
            fontName="Helvetica-Bold",
            fontSize=10,
            alignment=TA_CENTER,
        ),
        "mono": ParagraphStyle(
            "Mono",
            fontName="Courier",
            fontSize=8,
            textColor=C_MEDIUM,
            leading=12,
        ),
        "footer": ParagraphStyle(
            "Footer",
            fontName="Helvetica",
            fontSize=8,
            textColor=C_BORDER,
            alignment=TA_CENTER,
        ),
    }
    return styles


# ── Page template (header/footer on every page) ───────────────────────────────

class _PageTemplate:
    def __init__(self, report_date: str):
        self.report_date = report_date

    def __call__(self, canvas, doc):
        canvas.saveState()
        W, H = A4

        # Top blue bar
        canvas.setFillColor(BG_HEADER)
        canvas.rect(0, H - 1.1*cm, W, 1.1*cm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(1.5*cm, H - 0.75*cm, "MailGuard Scanner — Security Report")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#B5D4F4"))
        canvas.drawRightString(W - 1.5*cm, H - 0.75*cm, f"Generated: {self.report_date}")

        # Bottom footer bar
        canvas.setFillColor(C_LIGHT)
        canvas.rect(0, 0, W, 1*cm, fill=1, stroke=0)
        canvas.setFillColor(C_MEDIUM)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(1.5*cm, 0.35*cm, "CONFIDENTIAL — For internal use only")
        canvas.drawRightString(W - 1.5*cm, 0.35*cm, f"Page {doc.page}")
        canvas.restoreState()


# ── Cover page ────────────────────────────────────────────────────────────────

def _cover_page(styles, report_date, total_emails, overall_risk, stats):
    story = []
    W, H  = A4

    # Large title block (drawn as a table to get colored background)
    cover_data = [[
        Paragraph("MailGuard Scanner", styles["title"]),
    ]]
    cover_table = Table(cover_data, colWidths=[16*cm])
    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), BG_HEADER),
        ("TOPPADDING",    (0,0), (-1,-1), 28),
        ("BOTTOMPADDING", (0,0), (-1,-1), 20),
        ("LEFTPADDING",   (0,0), (-1,-1), 20),
        ("RIGHTPADDING",  (0,0), (-1,-1), 20),
        ("ROUNDEDCORNERS", [8]),
    ]))
    story.append(cover_table)
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Email Security Scan Report", styles["section"]))
    story.append(Paragraph(f"Report Date: {report_date}", styles["body"]))
    story.append(Spacer(1, 0.8*cm))

    # Summary stats as a 4-column table
    stat_data = [["Emails Scanned", "Dangerous", "Suspicious", "Safe"]]
    stat_data.append([
        str(total_emails),
        str(stats.get("dangerous", 0)),
        str(stats.get("suspicious", 0)),
        str(stats.get("safe", 0)),
    ])
    stat_table = Table(stat_data, colWidths=[4*cm]*4)
    stat_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0),  C_HEADER),
        ("TEXTCOLOR",     (0,0), (-1,0),  colors.white),
        ("FONTNAME",      (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 11),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_LIGHT, colors.white]),
        ("GRID",          (0,0), (-1,-1), 0.5, C_BORDER),
        ("TOPPADDING",    (0,0), (-1,-1), 10),
        ("BOTTOMPADDING", (0,0), (-1,-1), 10),
        ("TEXTCOLOR",     (0,1), (0,-1),  C_DARK),
        ("TEXTCOLOR",     (1,1), (1,-1),  C_DANGER),
        ("TEXTCOLOR",     (2,1), (2,-1),  C_WARN),
        ("TEXTCOLOR",     (3,1), (3,-1),  C_SAFE),
        ("FONTNAME",      (0,1), (-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",      (0,1), (-1,-1), 18),
    ]))
    story.append(stat_table)
    story.append(Spacer(1, 0.8*cm))

    # Overall risk banner
    risk_color = _risk_color(overall_risk)
    risk_bg    = _risk_bg(overall_risk)
    banner_data = [[Paragraph(
        f"Overall Risk Level: {overall_risk}",
        ParagraphStyle("Banner", fontName="Helvetica-Bold",
                       fontSize=14, textColor=risk_color, alignment=TA_CENTER)
    )]]
    banner = Table(banner_data, colWidths=[16*cm])
    banner.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), risk_bg),
        ("TOPPADDING",    (0,0), (-1,-1), 14),
        ("BOTTOMPADDING", (0,0), (-1,-1), 14),
        ("ROUNDEDCORNERS", [6]),
        ("BOX", (0,0), (-1,-1), 1, risk_color),
    ]))
    story.append(banner)
    story.append(PageBreak())
    return story


# ── Per-email section ─────────────────────────────────────────────────────────

def _email_section(idx, email_data, scan_result, styles):
    story = []

    overall  = scan_result.get("overall_risk", "UNKNOWN")
    r_color  = _risk_color(overall)
    r_bg     = _risk_bg(overall)

    # Email header bar
    header_data = [[
        Paragraph(f"Email #{idx+1}", styles["email_header"]),
        Paragraph(
            overall,
            ParagraphStyle("RH", fontName="Helvetica-Bold",
                           fontSize=10, textColor=r_color, alignment=TA_RIGHT),
        ),
    ]]
    header_table = Table(header_data, colWidths=[12*cm, 4*cm])
    header_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), r_bg),
        ("TOPPADDING",    (0,0), (-1,-1), 8),
        ("BOTTOMPADDING", (0,0), (-1,-1), 8),
        ("LEFTPADDING",   (0,0), (0,-1), 10),
        ("RIGHTPADDING",  (-1,0), (-1,-1), 10),
        ("BOX",           (0,0), (-1,-1), 0.5, r_color),
    ]))
    story.append(KeepTogether([header_table]))
    story.append(Spacer(1, 0.15*cm))

    # Email metadata table
    meta = [
        ["From",    email_data.get("from_email", "—")],
        ["Subject", email_data.get("subject", "—")],
        ["Date",    email_data.get("date", "—")],
    ]
    meta_table = Table(meta, colWidths=[3*cm, 13*cm])
    meta_table.setStyle(TableStyle([
        ("FONTNAME",      (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("TEXTCOLOR",     (0,0), (0,-1), C_HEADER),
        ("TEXTCOLOR",     (1,0), (1,-1), C_DARK),
        ("TOPPADDING",    (0,0), (-1,-1), 4),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
        ("LEFTPADDING",   (0,0), (-1,-1), 6),
        ("LINEBELOW",     (0,0), (-1,-2), 0.3, C_BORDER),
        ("BACKGROUND",    (0,0), (-1,-1), colors.white),
        ("BOX",           (0,0), (-1,-1), 0.5, C_BORDER),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.3*cm))

    # Content analysis
    content_res = scan_result.get("content", {})
    if content_res:
        story.append(Paragraph("Content Analysis", styles["section"]))
        c_rows = [["Check", "Result"]]
        c_rows.append(["Risk Score", f"{content_res.get('score', 0)}/100"])
        c_rows.append(["Risk Level", content_res.get("risk_level", "—")])
        kw = content_res.get("keyword_hits", [])
        c_rows.append(["Phishing Keywords", ", ".join(kw) if kw else "None"])
        c_rows.append(["Hidden HTML Content",
                        "YES — suspicious" if content_res.get("has_html_hidden") else "No"])
        notes = content_res.get("notes", [])
        for note in notes:
            c_rows.append(["Note", note])

        c_table = Table(c_rows, colWidths=[5*cm, 11*cm])
        c_table.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,0), C_HEADER),
            ("TEXTCOLOR",     (0,0), (-1,0), colors.white),
            ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",      (0,0), (-1,-1), 9),
            ("FONTNAME",      (0,1), (0,-1), "Helvetica-Bold"),
            ("TEXTCOLOR",     (0,1), (0,-1), C_MEDIUM),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_LIGHT, colors.white]),
            ("GRID",          (0,0), (-1,-1), 0.3, C_BORDER),
            ("TOPPADDING",    (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ("LEFTPADDING",   (0,0), (-1,-1), 7),
            ("ALIGN",         (0,0), (-1,0), "CENTER"),
        ]))
        story.append(c_table)
        story.append(Spacer(1, 0.3*cm))

    # Link scan results
    link_results = scan_result.get("links", [])
    if link_results:
        story.append(Paragraph(f"Link Scan Results ({len(link_results)} URL(s))", styles["section"]))
        l_rows = [["URL", "Risk", "Malicious Engines", "Flags"]]
        for lr in link_results:
            url_display = lr.get("url", "")[:55] + ("..." if len(lr.get("url","")) > 55 else "")
            l_rows.append([
                Paragraph(url_display, styles["mono"]),
                Paragraph(lr.get("risk","—"),
                          ParagraphStyle("LR", fontName="Helvetica-Bold",
                                         fontSize=8, textColor=_risk_color(lr.get("risk","")))),
                str(lr.get("malicious", 0)),
                Paragraph("; ".join(lr.get("flags", [])) or "—", styles["small"]),
            ])
        l_table = Table(l_rows, colWidths=[6*cm, 2.5*cm, 2.5*cm, 5*cm])
        l_table.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,0), C_HEADER),
            ("TEXTCOLOR",     (0,0), (-1,0), colors.white),
            ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",      (0,0), (-1,0), 9),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_LIGHT, colors.white]),
            ("GRID",          (0,0), (-1,-1), 0.3, C_BORDER),
            ("TOPPADDING",    (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ("LEFTPADDING",   (0,0), (-1,-1), 6),
            ("ALIGN",         (0,0), (-1,0), "CENTER"),
            ("ALIGN",         (2,1), (2,-1), "CENTER"),
            ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ]))
        story.append(l_table)
        story.append(Spacer(1, 0.3*cm))

    # Attachment scan results
    attach_results = scan_result.get("attachments", [])
    if attach_results:
        story.append(Paragraph(f"Attachment Scan ({len(attach_results)} file(s))", styles["section"]))
        a_rows = [["Filename", "Size (KB)", "Risk", "Detections", "SHA-256"]]
        for ar in attach_results:
            h = ar.get("sha256", "—")
            a_rows.append([
                Paragraph(ar.get("file","—"), styles["small"]),
                str(ar.get("size_kb","—")),
                Paragraph(ar.get("risk","—"),
                          ParagraphStyle("AR", fontName="Helvetica-Bold",
                                         fontSize=8, textColor=_risk_color(ar.get("risk","")))),
                f"{ar.get('malicious',0)}/{ar.get('total',0)}",
                Paragraph(h[:18] + "...", styles["mono"]),
            ])
        a_table = Table(a_rows, colWidths=[4*cm, 2*cm, 2.5*cm, 2.5*cm, 5*cm])
        a_table.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,0), C_HEADER),
            ("TEXTCOLOR",     (0,0), (-1,0), colors.white),
            ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",      (0,0), (-1,0), 8),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_LIGHT, colors.white]),
            ("GRID",          (0,0), (-1,-1), 0.3, C_BORDER),
            ("TOPPADDING",    (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ("LEFTPADDING",   (0,0), (-1,-1), 6),
            ("ALIGN",         (0,0), (-1,0), "CENTER"),
            ("ALIGN",         (1,1), (3,-1), "CENTER"),
            ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ]))
        story.append(a_table)
        story.append(Spacer(1, 0.3*cm))

    # Recommendation box
    rec_text, rec_bg, rec_border = _recommendation(overall)
    rec_data = [[Paragraph(f"Recommendation: {rec_text}",
                            ParagraphStyle("Rec", fontName="Helvetica-Bold",
                                           fontSize=10, textColor=_risk_color(overall)))]]
    rec_table = Table(rec_data, colWidths=[16*cm])
    rec_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), rec_bg),
        ("TOPPADDING",    (0,0), (-1,-1), 10),
        ("BOTTOMPADDING", (0,0), (-1,-1), 10),
        ("LEFTPADDING",   (0,0), (-1,-1), 12),
        ("BOX",           (0,0), (-1,-1), 1, _risk_color(overall)),
    ]))
    story.append(rec_table)
    story.append(Spacer(1, 0.6*cm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_BORDER))
    story.append(Spacer(1, 0.3*cm))
    return story


def _recommendation(risk: str):
    if risk == "DANGEROUS":
        return ("Delete immediately. Do NOT click any links or open attachments.",
                BG_DANGER, C_DANGER)
    elif risk == "SUSPICIOUS":
        return ("Review carefully before interacting. Verify sender identity.",
                BG_WARN, C_WARN)
    return ("Email appears safe. Standard caution advised.", BG_SAFE, C_SAFE)


# ── Main generate function ────────────────────────────────────────────────────

def generate_pdf_report(email_scan_results: list, output_filename: str = None) -> str:
    """
    Generate a PDF report from a list of scan results.

    Each item in email_scan_results should be:
    {
        "email":       <raw email dict from email_fetcher>,
        "content":     <result from content_analyzer>,
        "links":       <list from link_scanner>,
        "attachments": <list from attachment_scanner>,
        "overall_risk": str,
    }

    Returns the path to the generated PDF.
    """
    now         = datetime.now()
    date_str    = now.strftime("%Y-%m-%d %H:%M:%S")
    file_date   = now.strftime("%Y%m%d_%H%M%S")

    if not output_filename:
        output_filename = os.path.join(
            config.REPORTS_DIR, f"mailguard_report_{file_date}.pdf"
        )

    styles = _build_styles()

    # Compute summary stats
    total   = len(email_scan_results)
    danger  = sum(1 for r in email_scan_results if r.get("overall_risk") == "DANGEROUS")
    susp    = sum(1 for r in email_scan_results if r.get("overall_risk") == "SUSPICIOUS")
    safe    = total - danger - susp
    overall = _overall_risk(email_scan_results)
    stats   = {"dangerous": danger, "suspicious": susp, "safe": safe}

    doc = SimpleDocTemplate(
        output_filename,
        pagesize=A4,
        leftMargin=1.5*cm, rightMargin=1.5*cm,
        topMargin=2*cm, bottomMargin=1.8*cm,
        title="MailGuard Security Report",
        author="MailGuard Scanner",
    )

    page_cb = _PageTemplate(date_str)
    story   = []

    # Cover page
    story.extend(_cover_page(styles, date_str, total, overall, stats))

    # Individual email sections
    for i, result in enumerate(email_scan_results):
        story.extend(_email_section(i, result.get("email", {}), result, styles))

    doc.build(story, onFirstPage=page_cb, onLaterPages=page_cb)
    print(f"[ReportGenerator] PDF saved: {output_filename}")
    return output_filename


# ── Demo / test run ───────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Simulate scan results for testing (no real email needed)
    dummy_results = [
        {
            "email": {
                "from_email": "ph1sh1ng@secure-bank.ru",
                "subject":    "URGENT: Verify Your Account Now",
                "date":       "2026-04-27 10:42:00",
            },
            "content": {
                "score":           75,
                "risk_level":      "DANGEROUS",
                "keyword_hits":    ["urgent", "verify your account", "bank account"],
                "has_html_hidden": True,
                "shortened_urls":  ["https://bit.ly/3xFakeLink"],
                "notes":           [
                    "Phishing keywords found: urgent, verify your account",
                    "Hidden HTML content detected.",
                    "Shortened URL detected: bit.ly",
                ],
            },
            "links": [
                {
                    "url":        "https://bit.ly/3xFakeLink",
                    "risk":       "DANGEROUS",
                    "malicious":  28,
                    "suspicious": 5,
                    "total":      72,
                    "source":     "virustotal",
                    "flags":      ["Detected by 28/72 engines"],
                },
                {
                    "url":        "http://g00gle-secure-login.xyz/verify",
                    "risk":       "DANGEROUS",
                    "malicious":  0,
                    "suspicious": 1,
                    "total":      0,
                    "source":     "heuristic",
                    "flags":      ["Typosquatting keyword: g00gle", "Suspicious TLD: .xyz"],
                },
            ],
            "attachments": [
                {
                    "file":       "invoice.exe",
                    "size_kb":    142.5,
                    "sha256":     "a3f5b2c1d4e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0",
                    "risk":       "DANGEROUS",
                    "malicious":  34,
                    "suspicious": 3,
                    "total":      40,
                    "flags":      ["Dangerous file extension: .exe", "Detected by 34/40 engines"],
                },
            ],
            "overall_risk": "DANGEROUS",
        },
        {
            "email": {
                "from_email": "newsletter@promo-deals.biz",
                "subject":    "Exclusive offer — limited time",
                "date":       "2026-04-27 09:15:00",
            },
            "content": {
                "score":           35,
                "risk_level":      "SUSPICIOUS",
                "keyword_hits":    ["limited time offer", "free gift"],
                "has_html_hidden": False,
                "shortened_urls":  [],
                "notes":           ["Phishing keywords found: limited time offer"],
            },
            "links": [
                {
                    "url":        "https://promo-deals.biz/claim",
                    "risk":       "SUSPICIOUS",
                    "malicious":  0,
                    "suspicious": 3,
                    "total":      60,
                    "source":     "virustotal",
                    "flags":      ["Flagged as suspicious by 3 engines"],
                },
            ],
            "attachments": [],
            "overall_risk": "SUSPICIOUS",
        },
        {
            "email": {
                "from_email": "notifications@github.com",
                "subject":    "Your pull request was merged",
                "date":       "2026-04-27 08:30:00",
            },
            "content": {
                "score":           0,
                "risk_level":      "SAFE",
                "keyword_hits":    [],
                "has_html_hidden": False,
                "shortened_urls":  [],
                "notes":           [],
            },
            "links": [
                {
                    "url":        "https://github.com/user/repo/pull/42",
                    "risk":       "SAFE",
                    "malicious":  0,
                    "suspicious": 0,
                    "total":      72,
                    "source":     "virustotal",
                    "flags":      [],
                },
            ],
            "attachments": [],
            "overall_risk": "SAFE",
        },
    ]

    path = generate_pdf_report(dummy_results)
    print(f"Done! Report: {path}")
