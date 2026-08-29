"""
Attack Surface Mapper - Report Generator
---------------------------------------------
Turns the recon.run_recon() output into a professional PDF report -
an "attack surface overview" a client can use to understand their own
public footprint.
"""

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.lib.enums import TA_CENTER


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", fontSize=24, leading=28, spaceAfter=6,
        textColor=colors.HexColor("#1a1a1a"), fontName="Helvetica-Bold"
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle", fontSize=11, leading=14,
        textColor=colors.HexColor("#666666"), spaceAfter=16
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading", fontSize=15, leading=18, spaceBefore=18, spaceAfter=8,
        textColor=colors.HexColor("#1a1a1a"), fontName="Helvetica-Bold"
    ))
    styles.add(ParagraphStyle(
        name="BodyTextSmall", fontSize=9.5, leading=13,
        textColor=colors.HexColor("#333333")
    ))
    styles.add(ParagraphStyle(
        name="Disclaimer", fontSize=8, leading=11,
        textColor=colors.HexColor("#999999"), alignment=TA_CENTER
    ))
    return styles


def generate_pdf_report(recon_result: dict, output_path: str, prepared_by: str = "Attack Surface Mapper"):
    styles = _build_styles()
    doc = SimpleDocTemplate(
        output_path, pagesize=letter,
        topMargin=0.75 * inch, bottomMargin=0.75 * inch,
        leftMargin=0.75 * inch, rightMargin=0.75 * inch
    )
    story = []

    # --- Title ---
    story.append(Spacer(1, 40))
    story.append(Paragraph("Attack Surface Overview", styles["ReportTitle"]))
    story.append(Paragraph(f"Target domain: {recon_result['target']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Generated on: {recon_result['scanned_at']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Prepared by: {prepared_by}", styles["ReportSubtitle"]))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#dddddd")))
    story.append(Spacer(1, 16))

    # --- Executive summary ---
    story.append(Paragraph("Executive Summary", styles["SectionHeading"]))
    summary_text = (
        f"This report maps the publicly discoverable attack surface of "
        f"<b>{recon_result['target']}</b> using passive, non-intrusive reconnaissance: "
        f"certificate transparency logs, public DNS, and WHOIS records. "
        f"A total of <b>{recon_result['total_subdomains_found']}</b> subdomains were discovered, "
        f"of which <b>{len(recon_result['live_hosts'])}</b> were found to be live and publicly "
        f"reachable at the time of this scan. This overview is intended to help identify "
        f"forgotten, undocumented, or unmonitored assets that may need attention."
    )
    story.append(Paragraph(summary_text, styles["BodyTextSmall"]))
    story.append(Spacer(1, 16))

    # --- WHOIS ---
    story.append(Paragraph("Domain Registration (WHOIS)", styles["SectionHeading"]))
    whois_info = recon_result.get("whois", {})
    whois_data = [
        ["Registrar", whois_info.get("registrar") or "Not available"],
        ["Creation Date", whois_info.get("creation_date") or "Not available"],
        ["Expiration Date", whois_info.get("expiration_date") or "Not available"],
        ["Name Servers", ", ".join(whois_info.get("name_servers", [])) or "Not available"],
    ]
    whois_table = Table(whois_data, colWidths=[1.7 * inch, 4.3 * inch])
    whois_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#444444")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
    ]))
    story.append(whois_table)
    story.append(Spacer(1, 16))

    # --- Live hosts ---
    story.append(Paragraph("Live, Publicly Reachable Hosts", styles["SectionHeading"]))
    if recon_result["live_hosts"]:
        host_data = [["Host", "Status", "Server", "Page Title"]]
        for h in recon_result["live_hosts"]:
            host_data.append([
                f"{h['scheme']}://{h['hostname']}",
                str(h["status_code"]),
                h["server"] or "-",
                (h["title"] or "-")[:40]
            ])
        host_table = Table(host_data, colWidths=[2.1 * inch, 0.7 * inch, 1.4 * inch, 1.8 * inch])
        host_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
        ]))
        story.append(host_table)
    else:
        story.append(Paragraph("No live hosts were confirmed during this scan.", styles["BodyTextSmall"]))

    story.append(PageBreak())

    # --- All discovered subdomains ---
    story.append(Paragraph("All Discovered Subdomains", styles["SectionHeading"]))
    story.append(Paragraph(
        f"The following subdomains were discovered via certificate transparency logs. "
        f"'Resolves' indicates whether the subdomain currently points to an active IP address.",
        styles["BodyTextSmall"]
    ))
    story.append(Spacer(1, 8))

    sub_data = [["Subdomain", "Resolves", "IP Address(es)"]]
    for s in recon_result["subdomains"]:
        sub_data.append([
            s["hostname"],
            "Yes" if s["resolves"] else "No",
            ", ".join(s["ips"]) if s["ips"] else "-"
        ])
    sub_table = Table(sub_data, colWidths=[3 * inch, 0.9 * inch, 2.1 * inch])
    sub_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
    ]))
    story.append(sub_table)

    story.append(Spacer(1, 24))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#dddddd")))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "This report was generated using entirely passive, publicly available data sources "
        "(certificate transparency logs, public DNS, WHOIS) and standard HTTP requests "
        "equivalent to visiting a page in a browser. No exploitation, scanning, or "
        "unauthorized access of any kind was performed.",
        styles["Disclaimer"]
    ))

    doc.build(story)
    return output_path
