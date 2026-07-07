from typing import Any
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

def generate_pdf_report(    
    target_ip: str,
    scan_type: str,
    overall_risk: str,
    findings: list[dict[str, Any]],
    output_path: str,
    no_findings_message: str | None = None
) -> None:

    doc = SimpleDocTemplate(
        output_path,
        pagesize=landscape(A4),
        rightMargin=25,
        leftMargin=25,
        topMargin=25,
        bottomMargin=25
    )

    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("Vulnerability Scan Report", styles["Title"]))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"<b>Target IP:</b> {target_ip}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Scan Type:</b> {scan_type.upper()}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Scan Date:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Final Overall Risk:</b> {overall_risk.upper()}", styles["Normal"]))

    elements.append(Spacer(1, 16))

    risk_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for finding in findings:
        risk = str(finding.get("final_risk", "low")).lower()
        if risk in risk_counts:
            risk_counts[risk] += 1

    elements.append(Paragraph("Summary", styles["Heading2"]))
    elements.append(Paragraph(f"Total Findings: {len(findings)}", styles["Normal"]))
    elements.append(Paragraph(
        f"Critical: {risk_counts['critical']} | "
        f"High: {risk_counts['high']} | "
        f"Medium: {risk_counts['medium']} | "
        f"Low: {risk_counts['low']}",
        styles["Normal"]
    ))

    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Detailed Findings", styles["Heading2"]))

    if not findings:
        message = no_findings_message or (
            "No vulnerabilities or open services were detected during the scan."
        )

        elements.append(Paragraph(message, styles["Normal"]))

        doc.build(elements)
        return

    table_data = [[
        "Port",
        "Service",
        "Finding Type",
        "CVSS",
        "Exploit",
        "Risk",
        "Recommendation"
    ]]

    for finding in findings:
        exploit = "Yes" if finding.get("exploit_available") == 1 else "No"

        table_data.append([
            str(finding.get("port", "-")),
            str(finding.get("service", "-")),
            str(finding.get("finding_type", "-")),
            str(finding.get("cvss_score", "-")),
            exploit,
            str(finding.get("final_risk", "-")).upper(),
            Paragraph(str(finding.get("recommendation", "-")), styles["Normal"])
        ])

    table = Table(
        table_data,
        colWidths=[45, 70, 145, 45, 55, 60, 340],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))

    elements.append(table)

    doc.build(elements)