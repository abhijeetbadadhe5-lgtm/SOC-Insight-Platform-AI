from pathlib import Path
from typing import Dict, Any, BinaryIO
from datetime import datetime
import io
import logging

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, KeepTogether,
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart

logger = logging.getLogger("soc_insight_ai.reports.pdf")


class PDFGenerator:

    COLOR_DARK_NAVY = colors.HexColor("#0A0E27")
    COLOR_CYAN = colors.HexColor("#00D9FF")
    COLOR_PURPLE = colors.HexColor("#9B59B6")
    COLOR_GREEN = colors.HexColor("#00FF94")
    COLOR_CRITICAL = colors.HexColor("#FF0040")
    COLOR_HIGH = colors.HexColor("#FF6B35")
    COLOR_MEDIUM = colors.HexColor("#FFD700")
    COLOR_LOW = colors.HexColor("#00BFFF")
    COLOR_GRAY = colors.HexColor("#555555")
    COLOR_LIGHT_GRAY = colors.HexColor("#F0F0F0")

    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        self.styles.add(ParagraphStyle(
            name="ReportTitle", fontSize=24, leading=28, textColor=self.COLOR_DARK_NAVY,
            spaceAfter=6, alignment=TA_CENTER, fontName="Helvetica-Bold",
        ))
        self.styles.add(ParagraphStyle(
            name="ReportSubtitle", fontSize=12, leading=16, textColor=self.COLOR_GRAY,
            spaceAfter=20, alignment=TA_CENTER, fontName="Helvetica",
        ))
        self.styles.add(ParagraphStyle(
            name="SectionHeading", fontSize=16, leading=20, textColor=self.COLOR_DARK_NAVY,
            spaceBefore=20, spaceAfter=10, fontName="Helvetica-Bold",
            borderColor=self.COLOR_CYAN, borderWidth=0, borderPadding=0,
        ))
        self.styles.add(ParagraphStyle(
            name="SubHeading", fontSize=13, leading=16, textColor=self.COLOR_PURPLE,
            spaceBefore=12, spaceAfter=6, fontName="Helvetica-Bold",
        ))
        self.styles.add(ParagraphStyle(
            name="BodyTextCustom", fontSize=10, leading=15, textColor=colors.black,
            spaceAfter=10, alignment=TA_LEFT, fontName="Helvetica",
        ))
        self.styles.add(ParagraphStyle(
            name="MetricLabel", fontSize=9, textColor=self.COLOR_GRAY, fontName="Helvetica",
        ))
        self.styles.add(ParagraphStyle(
            name="MetricValue", fontSize=20, textColor=self.COLOR_DARK_NAVY, fontName="Helvetica-Bold",
        ))

    def _build_cover_page(self, data: Dict[str, Any]) -> list:
        elements = []
        elements.append(Spacer(1, 1.5 * inch))

        title_map = {
            "quarterly_ir": "Quarterly Incident Response Report",
            "halfyearly_soc": "Half-Yearly SOC Efficacy Report",
            "executive_security": "Executive Security Report",
            "risk_assessment": "Risk Assessment Report",
            "management_dashboard": "Management Dashboard Report",
        }
        title = title_map.get(data.get("report_type"), "SOC Insight AI Report")

        elements.append(Paragraph("SOC INSIGHT AI", self.styles["ReportTitle"]))
        elements.append(Paragraph(title, self.styles["ReportSubtitle"]))
        elements.append(Spacer(1, 0.5 * inch))

        period_start = data.get("period_start")
        period_end = data.get("period_end")
        period_text = ""
        if period_start and period_end:
            period_text = f"{period_start.strftime('%B %d, %Y')} — {period_end.strftime('%B %d, %Y')}"

        elements.append(Paragraph(period_text, self.styles["ReportSubtitle"]))
        elements.append(Spacer(1, 1 * inch))
        elements.append(Paragraph(
            f"Generated on {datetime.utcnow().strftime('%B %d, %Y at %H:%M UTC')}",
            self.styles["MetricLabel"],
        ))
        elements.append(PageBreak())
        return elements

    def _build_kpi_table(self, data: Dict[str, Any]) -> Table:
        kpi_data = [
            ["Metric", "Value", "Target", "Status"],
            ["Total Incidents", str(data.get("total_incidents", 0)), "-", "-"],
            ["Detection Rate", f"{data.get('detection_rate', 0)}%", "≥90%", self._status_text(data.get("detection_rate", 0), 90, True)],
            ["Closure Rate", f"{data.get('closure_rate', 0)}%", "≥95%", self._status_text(data.get("closure_rate", 0), 95, True)],
            ["False Positive Rate", f"{data.get('false_positive_rate', 0)}%", "≤15%", self._status_text(data.get("false_positive_rate", 0), 15, False)],
            ["Avg. MTTD (hours)", str(data.get("mttd_hours", 0)), "≤1.0", self._status_text(data.get("mttd_hours", 0), 1.0, False)],
            ["Avg. MTTR (hours)", str(data.get("mttr_hours", 0)), "≤4.0", self._status_text(data.get("mttr_hours", 0), 4.0, False)],
            ["Security Posture Score", f"{data.get('posture_score', 0)}/100", "≥80", self._status_text(data.get("posture_score", 0), 80, True)],
            ["SOC Maturity Level", data.get("maturity_level", "N/A"), "-", "-"],
        ]

        table = Table(kpi_data, colWidths=[2.2 * inch, 1.3 * inch, 1.0 * inch, 1.3 * inch])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), self.COLOR_DARK_NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 10),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, self.COLOR_LIGHT_GRAY]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
            ("FONTSIZE", (0, 1), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        return table

    def _status_text(self, value: float, target: float, higher_is_better: bool) -> str:
        if higher_is_better:
            return "On Target" if value >= target else "Below Target"
        return "On Target" if value <= target else "Above Target"

    def _build_severity_chart(self, data: Dict[str, Any]) -> Drawing:
        drawing = Drawing(400, 200)
        pie = Pie()
        pie.x = 100
        pie.y = 20
        pie.width = 160
        pie.height = 160

        values = [
            data.get("critical", 0), data.get("high", 0),
            data.get("medium", 0), data.get("low", 0),
        ]
        labels = ["Critical", "High", "Medium", "Low"]

        non_zero = [(v, l) for v, l in zip(values, labels) if v > 0]
        if not non_zero:
            non_zero = [(1, "No Data")]

        pie.data = [v for v, l in non_zero]
        pie.labels = [f"{l}: {v}" for v, l in non_zero]
        pie.slices.strokeWidth = 1
        pie.slices.strokeColor = colors.white

        chart_colors = [self.COLOR_CRITICAL, self.COLOR_HIGH, self.COLOR_MEDIUM, self.COLOR_LOW]
        for i in range(len(pie.data)):
            pie.slices[i].fillColor = chart_colors[i % len(chart_colors)]

        drawing.add(pie)
        return drawing

    def _build_severity_bar_chart(self, data: Dict[str, Any]) -> Drawing:
        drawing = Drawing(400, 200)
        chart = VerticalBarChart()
        chart.x = 50
        chart.y = 30
        chart.height = 150
        chart.width = 320

        values = [
            data.get("critical", 0), data.get("high", 0),
            data.get("medium", 0), data.get("low", 0),
        ]
        chart.data = [values]
        chart.categoryAxis.categoryNames = ["Critical", "High", "Medium", "Low"]
        chart.bars[0].fillColor = self.COLOR_CYAN
        chart.valueAxis.valueMin = 0

        drawing.add(chart)
        return drawing

    def _build_incident_table(self, incidents: list, max_rows: int = 30) -> Table:
        header = ["Incident ID", "Title", "Severity", "Status", "Category", "Detected"]
        rows = [header]

        severity_colors = {
            "critical": self.COLOR_CRITICAL, "high": self.COLOR_HIGH,
            "medium": self.COLOR_MEDIUM, "low": self.COLOR_LOW, "info": colors.gray,
        }

        for incident in incidents[:max_rows]:
            detected = incident.detected_at.strftime("%Y-%m-%d") if incident.detected_at else "N/A"
            rows.append([
                (incident.incident_id or "")[:12],
                (incident.title or "")[:35],
                incident.severity.upper(),
                incident.status.replace("_", " ").title(),
                incident.attack_category or "Other",
                detected,
            ])

        table = Table(rows, colWidths=[0.9 * inch, 2.1 * inch, 0.7 * inch, 0.9 * inch, 1.1 * inch, 0.8 * inch])
        style_commands = [
            ("BACKGROUND", (0, 0), (-1, 0), self.COLOR_DARK_NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, self.COLOR_LIGHT_GRAY]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]

        for row_idx, incident in enumerate(incidents[:max_rows], start=1):
            sev_color = severity_colors.get(incident.severity, colors.black)
            style_commands.append(("TEXTCOLOR", (2, row_idx), (2, row_idx), sev_color))
            style_commands.append(("FONTNAME", (2, row_idx), (2, row_idx), "Helvetica-Bold"))

        table.setStyle(TableStyle(style_commands))
        return table

    def _build_executive_summary_section(self, data: Dict[str, Any]) -> list:
        elements = []
        options = data.get("options", {})
        if not options.get("include_executive_summary", True):
            return elements

        elements.append(Paragraph("Executive Summary", self.styles["SectionHeading"]))

        total = data.get("total_incidents", 0)
        summary_text = (
            f"During the reporting period, the Security Operations Center processed a total of "
            f"{total} security incidents. The team maintained a detection rate of "
            f"{data.get('detection_rate', 0)}% and successfully closed {data.get('closure_rate', 0)}% "
            f"of reported incidents. The current Security Posture Score stands at "
            f"{data.get('posture_score', 0)}/100, classifying the SOC at a '{data.get('maturity_level', 'N/A')}' "
            f"maturity level. Average detection time (MTTD) was {data.get('mttd_hours', 0)} hours, and "
            f"average response time (MTTR) was {data.get('mttr_hours', 0)} hours."
        )
        elements.append(Paragraph(summary_text, self.styles["BodyTextCustom"]))
        return elements

    def _build_recommendations_section(self, data: Dict[str, Any]) -> list:
        elements = []
        options = data.get("options", {})
        if not options.get("include_recommendations", True):
            return elements

        elements.append(Paragraph("Recommendations", self.styles["SectionHeading"]))

        fp_rate = data.get("false_positive_rate", 0)
        closure_rate = data.get("closure_rate", 0)
        mttr = data.get("mttr_hours", 0)

        recommendations = []
        if fp_rate > 15:
            recommendations.append("Tune detection rules to reduce false positive rate and minimize analyst alert fatigue.")
        if closure_rate < 95:
            recommendations.append("Review incident triage workflows to improve closure rate and reduce backlog risk.")
        if mttr > 4:
            recommendations.append("Evaluate response automation opportunities to reduce mean time to respond.")
        if not recommendations:
            recommendations.append("Current SOC performance metrics meet or exceed target thresholds. Continue current operational practices.")

        for rec in recommendations:
            elements.append(Paragraph(f"• {rec}", self.styles["BodyTextCustom"]))

        return elements

    def _build_compliance_section(self, data: Dict[str, Any]) -> list:
        elements = []
        options = data.get("options", {})
        if not options.get("include_compliance", True):
            return elements

        elements.append(Paragraph("Compliance Framework Alignment", self.styles["SectionHeading"]))
        frameworks = options.get("compliance_frameworks", ["NIST CSF", "ISO 27001", "CIS Controls"])
        text = (
            f"Incident response activities during this period have been mapped against the following "
            f"compliance frameworks: {', '.join(frameworks)}. Detailed control-level mapping is available "
            f"through the platform's compliance reporting module."
        )
        elements.append(Paragraph(text, self.styles["BodyTextCustom"]))
        return elements

    def _build_content(self, data: Dict[str, Any]) -> list:
        elements = []
        elements.extend(self._build_cover_page(data))
        elements.extend(self._build_executive_summary_section(data))

        elements.append(Paragraph("Key Performance Indicators", self.styles["SectionHeading"]))
        elements.append(self._build_kpi_table(data))
        elements.append(Spacer(1, 0.3 * inch))

        options = data.get("options", {})
        if options.get("include_charts", True):
            elements.append(Paragraph("Severity Distribution", self.styles["SectionHeading"]))
            elements.append(self._build_severity_chart(data))
            elements.append(Spacer(1, 0.2 * inch))
            elements.append(self._build_severity_bar_chart(data))
            elements.append(PageBreak())

        elements.extend(self._build_recommendations_section(data))
        elements.extend(self._build_compliance_section(data))

        incidents = data.get("incidents", [])
        if incidents:
            elements.append(PageBreak())
            elements.append(Paragraph(f"Incident Detail (showing up to 30 of {len(incidents)})", self.styles["SectionHeading"]))
            elements.append(self._build_incident_table(incidents))

        return elements

    def generate(self, data: Dict[str, Any], output_path: Path) -> None:
        doc = SimpleDocTemplate(
            str(output_path), pagesize=letter,
            topMargin=0.75 * inch, bottomMargin=0.75 * inch,
            leftMargin=0.75 * inch, rightMargin=0.75 * inch,
        )
        elements = self._build_content(data)
        doc.build(elements)
        logger.info(f"PDF report generated at {output_path}")

    def generate_to_buffer(self, data: Dict[str, Any], buffer: BinaryIO) -> None:
        doc = SimpleDocTemplate(
            buffer, pagesize=letter,
            topMargin=0.75 * inch, bottomMargin=0.75 * inch,
            leftMargin=0.75 * inch, rightMargin=0.75 * inch,
        )
        elements = self._build_content(data)
        doc.build(elements)
        logger.info("PDF report generated to buffer")