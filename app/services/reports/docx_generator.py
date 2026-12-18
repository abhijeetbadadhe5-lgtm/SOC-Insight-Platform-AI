from pathlib import Path
from typing import Dict, Any
from datetime import datetime
import logging

from docx import Document
from docx.shared import Pt, Inches, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

logger = logging.getLogger("soc_insight_ai.reports.docx")


class DOCXGenerator:

    COLOR_DARK_NAVY = RGBColor(0x0A, 0x0E, 0x27)
    COLOR_CYAN = RGBColor(0x00, 0xD9, 0xFF)
    COLOR_PURPLE = RGBColor(0x9B, 0x59, 0xB6)
    COLOR_CRITICAL = RGBColor(0xFF, 0x00, 0x40)
    COLOR_HIGH = RGBColor(0xFF, 0x6B, 0x35)
    COLOR_MEDIUM = RGBColor(0xB8, 0x96, 0x00)
    COLOR_LOW = RGBColor(0x00, 0x8F, 0xBF)
    COLOR_GRAY = RGBColor(0x55, 0x55, 0x55)

    def _set_cell_background(self, cell, color_hex: str):
        shading_elm = OxmlElement("w:shd")
        shading_elm.set(qn("w:fill"), color_hex)
        cell._tc.get_or_add_tcPr().append(shading_elm)

    def _add_title_page(self, doc: Document, data: Dict[str, Any]):
        title_map = {
            "quarterly_ir": "Quarterly Incident Response Report",
            "halfyearly_soc": "Half-Yearly SOC Efficacy Report",
            "executive_security": "Executive Security Report",
            "risk_assessment": "Risk Assessment Report",
            "management_dashboard": "Management Dashboard Report",
        }
        title = title_map.get(data.get("report_type"), "SOC Insight AI Report")

        for _ in range(4):
            doc.add_paragraph()

        heading = doc.add_paragraph()
        heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = heading.add_run("SOC INSIGHT AI")
        run.font.size = Pt(32)
        run.font.bold = True
        run.font.color.rgb = self.COLOR_DARK_NAVY

        subtitle = doc.add_paragraph()
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = subtitle.add_run(title)
        run.font.size = Pt(16)
        run.font.color.rgb = self.COLOR_GRAY

        period_start = data.get("period_start")
        period_end = data.get("period_end")
        if period_start and period_end:
            period_para = doc.add_paragraph()
            period_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = period_para.add_run(f"{period_start.strftime('%B %d, %Y')} — {period_end.strftime('%B %d, %Y')}")
            run.font.size = Pt(13)
            run.font.color.rgb = self.COLOR_GRAY

        for _ in range(3):
            doc.add_paragraph()

        gen_para = doc.add_paragraph()
        gen_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = gen_para.add_run(f"Generated on {datetime.utcnow().strftime('%B %d, %Y at %H:%M UTC')}")
        run.font.size = Pt(9)
        run.font.color.rgb = self.COLOR_GRAY

        doc.add_page_break()

    def _add_section_heading(self, doc: Document, text: str):
        heading = doc.add_heading(level=1)
        run = heading.add_run(text)
        run.font.color.rgb = self.COLOR_DARK_NAVY
        run.font.size = Pt(18)
        run.font.bold = True

    def _add_body_text(self, doc: Document, text: str):
        para = doc.add_paragraph(text)
        para.style.font.size = Pt(10.5)
        for run in para.runs:
            run.font.size = Pt(10.5)

    def _status_text(self, value: float, target: float, higher_is_better: bool) -> str:
        if higher_is_better:
            return "On Target" if value >= target else "Below Target"
        return "On Target" if value <= target else "Above Target"

    def _add_executive_summary(self, doc: Document, data: Dict[str, Any]):
        options = data.get("options", {})
        if not options.get("include_executive_summary", True):
            return

        self._add_section_heading(doc, "Executive Summary")
        total = data.get("total_incidents", 0)
        summary = (
            f"During the reporting period, the Security Operations Center processed a total of "
            f"{total} security incidents. The team maintained a detection rate of "
            f"{data.get('detection_rate', 0)}% and successfully closed {data.get('closure_rate', 0)}% "
            f"of reported incidents. The current Security Posture Score stands at "
            f"{data.get('posture_score', 0)}/100, classifying the SOC at a "
            f"'{data.get('maturity_level', 'N/A')}' maturity level. Average detection time (MTTD) was "
            f"{data.get('mttd_hours', 0)} hours, and average response time (MTTR) was "
            f"{data.get('mttr_hours', 0)} hours."
        )
        self._add_body_text(doc, summary)

    def _add_kpi_table(self, doc: Document, data: Dict[str, Any]):
        self._add_section_heading(doc, "Key Performance Indicators")

        table = doc.add_table(rows=1, cols=4)
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER

        header_cells = table.rows[0].cells
        headers = ["Metric", "Value", "Target", "Status"]
        for i, header in enumerate(headers):
            header_cells[i].text = header
            self._set_cell_background(header_cells[i], "0A0E27")
            for para in header_cells[i].paragraphs:
                for run in para.runs:
                    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                    run.font.bold = True
                    run.font.size = Pt(10)

        rows_data = [
            ("Total Incidents", str(data.get("total_incidents", 0)), "-", "-"),
            ("Detection Rate", f"{data.get('detection_rate', 0)}%", "≥90%", self._status_text(data.get("detection_rate", 0), 90, True)),
            ("Closure Rate", f"{data.get('closure_rate', 0)}%", "≥95%", self._status_text(data.get("closure_rate", 0), 95, True)),
            ("False Positive Rate", f"{data.get('false_positive_rate', 0)}%", "≤15%", self._status_text(data.get("false_positive_rate", 0), 15, False)),
            ("Avg. MTTD (hours)", str(data.get("mttd_hours", 0)), "≤1.0", self._status_text(data.get("mttd_hours", 0), 1.0, False)),
            ("Avg. MTTR (hours)", str(data.get("mttr_hours", 0)), "≤4.0", self._status_text(data.get("mttr_hours", 0), 4.0, False)),
            ("Security Posture Score", f"{data.get('posture_score', 0)}/100", "≥80", self._status_text(data.get("posture_score", 0), 80, True)),
            ("SOC Maturity Level", data.get("maturity_level", "N/A"), "-", "-"),
        ]

        for row_data in rows_data:
            row_cells = table.add_row().cells
            for i, value in enumerate(row_data):
                row_cells[i].text = value
                for para in row_cells[i].paragraphs:
                    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    for run in para.runs:
                        run.font.size = Pt(9.5)

        doc.add_paragraph()

    def _add_severity_breakdown(self, doc: Document, data: Dict[str, Any]):
        self._add_section_heading(doc, "Severity Breakdown")

        table = doc.add_table(rows=1, cols=2)
        table.style = "Table Grid"

        header_cells = table.rows[0].cells
        header_cells[0].text = "Severity Level"
        header_cells[1].text = "Incident Count"
        self._set_cell_background(header_cells[0], "0A0E27")
        self._set_cell_background(header_cells[1], "0A0E27")
        for cell in header_cells:
            for para in cell.paragraphs:
                for run in para.runs:
                    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                    run.font.bold = True

        severity_data = [
            ("Critical", data.get("critical", 0), "FF0040"),
            ("High", data.get("high", 0), "FF6B35"),
            ("Medium", data.get("medium", 0), "B89600"),
            ("Low", data.get("low", 0), "008FBF"),
        ]

        for severity, count, color_hex in severity_data:
            row_cells = table.add_row().cells
            row_cells[0].text = severity
            row_cells[1].text = str(count)
            for run in row_cells[0].paragraphs[0].runs:
                run.font.color.rgb = RGBColor(int(color_hex[0:2], 16), int(color_hex[2:4], 16), int(color_hex[4:6], 16))
                run.font.bold = True

        doc.add_paragraph()

    def _add_recommendations(self, doc: Document, data: Dict[str, Any]):
        options = data.get("options", {})
        if not options.get("include_recommendations", True):
            return

        self._add_section_heading(doc, "Recommendations")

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
            doc.add_paragraph(rec, style="List Bullet")

    def _add_compliance_section(self, doc: Document, data: Dict[str, Any]):
        options = data.get("options", {})
        if not options.get("include_compliance", True):
            return

        self._add_section_heading(doc, "Compliance Framework Alignment")
        frameworks = options.get("compliance_frameworks", ["NIST CSF", "ISO 27001", "CIS Controls"])
        text = (
            f"Incident response activities during this period have been mapped against the following "
            f"compliance frameworks: {', '.join(frameworks)}. Detailed control-level mapping is available "
            f"through the platform's compliance reporting module."
        )
        self._add_body_text(doc, text)

    def _add_incident_table(self, doc: Document, incidents: list, max_rows: int = 50):
        if not incidents:
            return

        doc.add_page_break()
        self._add_section_heading(doc, f"Incident Detail (showing up to {max_rows} of {len(incidents)})")

        table = doc.add_table(rows=1, cols=6)
        table.style = "Table Grid"

        headers = ["Incident ID", "Title", "Severity", "Status", "Category", "Detected"]
        header_cells = table.rows[0].cells
        for i, header in enumerate(headers):
            header_cells[i].text = header
            self._set_cell_background(header_cells[i], "0A0E27")
            for run in header_cells[i].paragraphs[0].runs:
                run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                run.font.bold = True
                run.font.size = Pt(9)

        severity_colors = {
            "critical": RGBColor(0xFF, 0x00, 0x40), "high": RGBColor(0xFF, 0x6B, 0x35),
            "medium": RGBColor(0xB8, 0x96, 0x00), "low": RGBColor(0x00, 0x8F, 0xBF),
            "info": RGBColor(0x80, 0x80, 0x80),
        }

        for incident in incidents[:max_rows]:
            row_cells = table.add_row().cells
            detected = incident.detected_at.strftime("%Y-%m-%d") if incident.detected_at else "N/A"
            values = [
                (incident.incident_id or "")[:14],
                (incident.title or "")[:40],
                incident.severity.upper(),
                incident.status.replace("_", " ").title(),
                incident.attack_category or "Other",
                detected,
            ]
            for i, value in enumerate(values):
                row_cells[i].text = str(value)
                for run in row_cells[i].paragraphs[0].runs:
                    run.font.size = Pt(8)
                    if i == 2:
                        run.font.color.rgb = severity_colors.get(incident.severity, RGBColor(0, 0, 0))
                        run.font.bold = True

    def generate(self, data: Dict[str, Any], output_path: Path) -> None:
        doc = Document()

        section = doc.sections[0]
        section.left_margin = Cm(2)
        section.right_margin = Cm(2)

        self._add_title_page(doc, data)
        self._add_executive_summary(doc, data)
        self._add_kpi_table(doc, data)
        self._add_severity_breakdown(doc, data)
        self._add_recommendations(doc, data)
        self._add_compliance_section(doc, data)
        self._add_incident_table(doc, data.get("incidents", []))

        doc.save(str(output_path))
        logger.info(f"DOCX report generated at {output_path}")