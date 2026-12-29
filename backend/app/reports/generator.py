"""PDF (ReportLab) and CSV security posture report generators."""
import csv
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.compliance.service import get_compliance_summary
from app.core.config import settings
from app.models import AIAnalysisHistory, CloudAccount, CloudResource, GeneratedReport, SecurityFinding
from app.services.risk_engine import get_org_risk_summary


def generate_security_report(
    db: Session,
    *,
    organization_id: str,
    user_id: str,
    report_format: str,
    title: Optional[str] = None,
    account_id: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    severity: Optional[str] = None,
) -> GeneratedReport:
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    now = datetime.now(timezone.utc)

    fq = db.query(SecurityFinding).filter(SecurityFinding.organization_id == organization_id)
    if account_id:
        fq = fq.filter(SecurityFinding.account_id == account_id)
    if date_from:
        fq = fq.filter(SecurityFinding.created_at >= date_from)
    if date_to:
        fq = fq.filter(SecurityFinding.created_at <= date_to)
    if severity:
        fq = fq.filter(SecurityFinding.severity == severity.lower())

    findings = fq.order_by(SecurityFinding.risk_score.desc()).all()
    resources = db.query(CloudResource).filter(CloudResource.organization_id == organization_id)
    if account_id:
        resources = resources.filter(CloudResource.account_id == account_id)
    resource_map = {r.id: r for r in resources.all()}
    account_map = {
        a.id: a for a in db.query(CloudAccount).filter(CloudAccount.organization_id == organization_id).all()
    }
    risk_summary = get_org_risk_summary(db, organization_id, account_id)
    compliance = get_compliance_summary(db, organization_id, account_id)

    # Fetch latest AI explanation per finding if available
    ai_map: Dict[str, str] = {}
    ai_rows = (
        db.query(AIAnalysisHistory)
        .filter(AIAnalysisHistory.organization_id == organization_id, AIAnalysisHistory.interaction_type == "finding_analysis")
        .order_by(AIAnalysisHistory.created_at.desc())
        .all()
    )
    for row in ai_rows:
        if row.finding_id and row.finding_id not in ai_map:
            ai_map[row.finding_id] = str(row.response_payload.get("simple_explanation", ""))[:400]

    includes_demo = any(f.is_demo for f in findings) or any(
        a.is_demo for a in account_map.values() if not account_id or a.id == account_id
    )
    report_title = title or f"AI Cloud Security Guardian Report ({now.strftime('%Y-%m-%d')})"
    filename = f"guardian-report-{uuid.uuid4().hex[:10]}.{report_format}"
    file_path = os.path.abspath(os.path.join(settings.REPORTS_DIR, filename))

    if report_format == "csv":
        with open(file_path, "w", newline="", encoding="utf-8") as fp:
            writer = csv.writer(fp)
            writer.writerow([
                "Finding ID", "Data Source", "AWS Account", "Rule ID", "Severity", "Risk Score",
                "Status", "Service", "Region", "Resource Type", "Resource Name", "Title",
                "Recommended Remediation", "AI Explanation Summary", "Detected At"
            ])
            for f in findings:
                acc = account_map.get(f.account_id)
                res = resource_map.get(f.resource_db_id)
                writer.writerow([
                    f.id,
                    "DEMO DATA" if f.is_demo else "LIVE AWS",
                    f"{acc.name} ({acc.aws_account_id})" if acc else f.account_id,
                    f.rule_id,
                    f.severity.upper(),
                    f.risk_score,
                    f.status,
                    f.service,
                    f.region,
                    f.resource_type,
                    res.resource_name if res else "",
                    f.title,
                    f.remediation_summary,
                    ai_map.get(f.id, ""),
                    f.last_detected_at.isoformat(),
                ])
    else:
        _render_pdf(file_path, report_title, now, risk_summary, compliance, findings, account_map, resource_map, ai_map, includes_demo)

    size_bytes = os.path.getsize(file_path)
    report = GeneratedReport(
        organization_id=organization_id,
        account_id=account_id,
        generated_by_user_id=user_id,
        title=report_title,
        report_format=report_format,
        filters={
            "account_id": account_id,
            "date_from": date_from.isoformat() if date_from else None,
            "date_to": date_to.isoformat() if date_to else None,
            "severity": severity,
        },
        file_path=file_path,
        file_size_bytes=size_bytes,
        includes_demo_data=includes_demo,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _render_pdf(
    file_path: str,
    title: str,
    generated_at: datetime,
    risk_summary: Dict[str, Any],
    compliance: Dict[str, Any],
    findings: List[SecurityFinding],
    account_map: Dict[str, CloudAccount],
    resource_map: Dict[str, CloudResource],
    ai_map: Dict[str, str],
    includes_demo: bool,
) -> None:
    doc = SimpleDocTemplate(file_path, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("GuardianTitle", parent=styles["Title"], textColor=colors.HexColor("#0f172a"), fontSize=18)
    h2_style = ParagraphStyle("GuardianH2", parent=styles["Heading2"], textColor=colors.HexColor("#0284c7"), fontSize=13, spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("GuardianBody", parent=styles["BodyText"], fontSize=8.5, leading=11)

    story = [
        Paragraph(title, title_style),
        Paragraph(
            f"Generated: {generated_at.strftime('%Y-%m-%d %H:%M UTC')} | "
            f"Data Classification: {'CONTAINS DEMO DATA (SIMULATED)' if includes_demo else 'LIVE AWS SCAN DATA'}",
            body_style,
        ),
        Spacer(1, 10),
        Paragraph("Executive Posture Summary (Internal Heuristic Score)", h2_style),
    ]

    kpi_table = Table([
        ["Security Score", "Total Resources", "Open Findings", "Critical", "High", "Medium", "Low"],
        [
            f"{risk_summary['overall_score']}/100",
            str(risk_summary["total_resources"]),
            str(risk_summary["open_findings"]),
            str(risk_summary["critical_count"]),
            str(risk_summary["high_count"]),
            str(risk_summary["medium_count"]),
            str(risk_summary["low_count"]),
        ],
    ], colWidths=[80, 80, 80, 70, 70, 70, 70])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(kpi_table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(risk_summary["methodology"]["disclaimer"], body_style))

    story.append(Paragraph("Compliance Summary (Informational Evaluation)", h2_style))
    comp_rows = [["Framework", "Passing", "Failing", "Not Evaluated", "Score %"]]
    for fw in compliance["frameworks"]:
        comp_rows.append([fw["framework"], str(fw["passing"]), str(fw["failing"]), str(fw["not_evaluated"]), f"{fw['compliance_percentage']}%"])
    comp_table = Table(comp_rows, colWidths=[180, 85, 85, 95, 75])
    comp_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284c7")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
    ]))
    story.append(comp_table)

    story.append(Paragraph(f"Security Findings ({len(findings)} records)", h2_style))
    f_rows = [["Rule", "Severity", "Score", "Resource", "Issue & Remediation"]]
    for f in findings[:60]:
        res = resource_map.get(f.resource_db_id)
        acc = account_map.get(f.account_id)
        ai_note = f"<br/><i>AI Note: {ai_map[f.id][:160]}</i>" if f.id in ai_map else ""
        demo_prefix = "[DEMO] " if f.is_demo else ""
        detail_html = (
            f"<b>{demo_prefix}{f.title}</b><br/>"
            f"Account: {acc.aws_account_id if acc else f.account_id} | Region: {f.region} | Status: {f.status}<br/>"
            f"Fix: {f.remediation_summary[:220]}{ai_note}"
        )
        f_rows.append([
            f.rule_id,
            f.severity.upper(),
            str(f.risk_score),
            Paragraph(res.resource_name if res else f.resource_type, body_style),
            Paragraph(detail_html, body_style),
        ])
    ft = Table(f_rows, colWidths=[68, 52, 38, 92, 270], repeatRows=1)
    ft.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("FONTSIZE", (0, 1), (-1, -1), 7.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(ft)
    doc.build(story)
