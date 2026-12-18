from pathlib import Path
from typing import Dict, Any
from datetime import datetime
import logging

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.chart import PieChart, BarChart, Reference
from openpyxl.worksheet.worksheet import Worksheet

logger = logging.getLogger("soc_insight_ai.reports.excel")


class ExcelGenerator:

    COLOR_DARK_NAVY = "0A0E27"
    COLOR_CYAN = "00D9FF"
    COLOR_PURPLE = "9B59B6"
    COLOR_CRITICAL = "FF0040"
    COLOR_HIGH = "FF6B35"
    COLOR_MEDIUM = "FFD700"
    COLOR_LOW = "00BFFF"
    COLOR_LIGHT_GRAY = "F0F0F0"
    COLOR_WHITE = "FFFFFF"

    def _header_style(self):
        return {
            "fill": PatternFill(start_color=self.COLOR_DARK_NAVY, end_color=self.COLOR_DARK_NAVY, fill_type="solid"),
            "font": Font(color=self.COLOR_CYAN, bold=True, size=11),
            "alignment": Alignment(horizontal="center", vertical="center"),
        }

    def _apply_header_row(self, ws: Worksheet, row: int, headers: list, start_col: int = 1):
        style = self._header_style()
        for i, header in enumerate(headers, start=start_col):
            cell = ws.cell(row=row, column=i, value=header)
            cell.fill = style["fill"]
            cell.font = style["font"]
            cell.alignment = style["alignment"]

    def _status_text(self, value: float, target: float, higher_is_better: bool) -> str:
        if higher_is_better:
            return "On Target" if value >= target else "Below Target"
        return "On Target" if value <= target else "Above Target"

    def _build_summary_sheet(self, wb: Workbook, data: Dict[str, Any]):
        ws = wb.active
        ws.title = "Summary"

        title_map = {
            "quarterly_ir": "Quarterly Incident Response Report",
            "halfyearly_soc": "Half-Yearly SOC Efficacy Report",
            "executive_security": "Executive Security Report",
            "risk_assessment": "Risk Assessment Report",
            "management_dashboard": "Management Dashboard Report",
        }
        title = title_map.get(data.get("report_type"), "SOC Insight AI Report")

        ws.merge_cells("A1:D1")
        ws["A1"] = "SOC INSIGHT AI"
        ws["A1"].font = Font(size=20, bold=True, color=self.COLOR_DARK_NAVY)
        ws["A1"].alignment = Alignment(horizontal="center")

        ws.merge_cells("A2:D2")
        ws["A2"] = title
        ws["A2"].font = Font(size=13, color="555555")
        ws["A2"].alignment = Alignment(horizontal="center")

        period_start = data.get("period_start")
        period_end = data.get("period_end")
        if period_start and period_end:
            ws.merge_cells("A3:D3")
            ws["A3"] = f"{period_start.strftime('%B %d, %Y')} — {period_end.strftime('%B %d, %Y')}"
            ws["A3"].font = Font(size=10, color="777777")
            ws["A3"].alignment = Alignment(horizontal="center")

        ws.merge_cells("A4:D4")
        ws["A4"] = f"Generated on {datetime.utcnow().strftime('%B %d, %Y at %H:%M UTC')}"
        ws["A4"].font = Font(size=8, italic=True, color="999999")
        ws["A4"].alignment = Alignment(horizontal="center")

        row = 6
        self._apply_header_row(ws, row, ["Metric", "Value", "Target", "Status"])
        row += 1

        kpi_rows = [
            ("Total Incidents", data.get("total_incidents", 0), "-", "-"),
            ("Detection Rate", f"{data.get('detection_rate', 0)}%", "≥90%", self._status_text(data.get("detection_rate", 0), 90, True)),
            ("Closure Rate", f"{data.get('closure_rate', 0)}%", "≥95%", self._status_text(data.get("closure_rate", 0), 95, True)),
            ("False Positive Rate", f"{data.get('false_positive_rate', 0)}%", "≤15%", self._status_text(data.get("false_positive_rate", 0), 15, False)),
            ("Avg. MTTD (hours)", data.get("mttd_hours", 0), "≤1.0", self._status_text(data.get("mttd_hours", 0), 1.0, False)),
            ("Avg. MTTR (hours)", data.get("mttr_hours", 0), "≤4.0", self._status_text(data.get("mttr_hours", 0), 4.0, False)),
            ("Security Posture Score", f"{data.get('posture_score', 0)}/100", "≥80", self._status_text(data.get("posture_score", 0), 80, True)),
            ("SOC Maturity Level", data.get("maturity_level", "N/A"), "-", "-"),
        ]

        for metric, value, target, status in kpi_rows:
            ws.cell(row=row, column=1, value=metric).font = Font(bold=True)
            ws.cell(row=row, column=2, value=value)
            ws.cell(row=row, column=3, value=target)
            status_cell = ws.cell(row=row, column=4, value=status)
            if status == "On Target":
                status_cell.font = Font(color="008000", bold=True)
            elif status in ("Below Target", "Above Target"):
                status_cell.font = Font(color="CC0000", bold=True)
            row += 1

        row += 2
        ws.cell(row=row, column=1, value="Severity Breakdown").font = Font(size=13, bold=True, color=self.COLOR_DARK_NAVY)
        row += 1

        sev_header_row = row
        self._apply_header_row(ws, row, ["Severity", "Count"])
        row += 1

        severity_colors = {
            "Critical": self.COLOR_CRITICAL, "High": self.COLOR_HIGH,
            "Medium": self.COLOR_MEDIUM, "Low": self.COLOR_LOW,
        }
        sev_data_start = row
        for severity, color_hex in severity_colors.items():
            ws.cell(row=row, column=1, value=severity).fill = PatternFill(start_color=color_hex, end_color=color_hex, fill_type="solid")
            ws.cell(row=row, column=2, value=data.get(severity.lower(), 0))
            row += 1
        sev_data_end = row - 1

        chart = PieChart()
        chart.title = "Severity Distribution"
        chart_data = Reference(ws, min_col=2, min_row=sev_header_row, max_row=sev_data_end)
        chart_labels = Reference(ws, min_col=1, min_row=sev_data_start, max_row=sev_data_end)
        chart.add_data(chart_data, titles_from_data=True)
        chart.set_categories(chart_labels)
        chart.height = 8
        chart.width = 12
        ws.add_chart(chart, f"F{sev_header_row}")

        for col, width in zip("ABCD", [25, 15, 12, 15]):
            ws.column_dimensions[col].width = width

    def _build_incidents_sheet(self, wb: Workbook, incidents: list):
        ws = wb.create_sheet("Incidents")

        headers = [
            "Incident ID", "Title", "Severity", "Status", "Attack Category",
            "Source IP", "Destination IP", "Affected Host", "Affected User",
            "Source Tool", "MITRE Tactic", "MITRE Technique", "MITRE Technique ID",
            "Assigned Analyst", "False Positive", "Risk Score",
            "Detected At", "Responded At", "Resolved At", "MTTD (hrs)", "MTTR (hrs)",
        ]
        self._apply_header_row(ws, 1, headers)

        severity_fill = {
            "critical": PatternFill(start_color=self.COLOR_CRITICAL, end_color=self.COLOR_CRITICAL, fill_type="solid"),
            "high": PatternFill(start_color=self.COLOR_HIGH, end_color=self.COLOR_HIGH, fill_type="solid"),
            "medium": PatternFill(start_color=self.COLOR_MEDIUM, end_color=self.COLOR_MEDIUM, fill_type="solid"),
            "low": PatternFill(start_color=self.COLOR_LOW, end_color=self.COLOR_LOW, fill_type="solid"),
        }

        for row_idx, incident in enumerate(incidents, start=2):
            values = [
                incident.incident_id, incident.title, incident.severity.upper(), incident.status,
                incident.attack_category, incident.source_ip, incident.destination_ip,
                incident.affected_host, incident.affected_user, incident.source_tool,
                incident.mitre_tactic, incident.mitre_technique, incident.mitre_technique_id,
                incident.assigned_analyst, incident.false_positive, incident.risk_score,
                incident.detected_at.strftime("%Y-%m-%d %H:%M:%S") if incident.detected_at else None,
                incident.responded_at.strftime("%Y-%m-%d %H:%M:%S") if incident.responded_at else None,
                incident.resolved_at.strftime("%Y-%m-%d %H:%M:%S") if incident.resolved_at else None,
                incident.mttd_hours, incident.mttr_hours,
            ]
            for col_idx, value in enumerate(values, start=1):
                ws.cell(row=row_idx, column=col_idx, value=value)

            sev_fill = severity_fill.get(incident.severity)
            if sev_fill:
                ws.cell(row=row_idx, column=3).fill = sev_fill

        for col_idx in range(1, len(headers) + 1):
            ws.column_dimensions[get_column_letter(col_idx)].width = 18

        ws.freeze_panes = "A2"
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(incidents) + 1}"

    def _build_trends_sheet(self, wb: Workbook, data: Dict[str, Any]):
        ws = wb.create_sheet("Trends & Categories")

        incidents = data.get("incidents", [])
        from collections import Counter
        category_counts = Counter(i.attack_category or "Other" for i in incidents)

        ws["A1"] = "Attack Category Breakdown"
        ws["A1"].font = Font(size=13, bold=True, color=self.COLOR_DARK_NAVY)

        self._apply_header_row(ws, 3, ["Category", "Incident Count", "Percentage"])
        row = 4
        total = len(incidents) or 1
        for category, count in category_counts.most_common():
            ws.cell(row=row, column=1, value=category)
            ws.cell(row=row, column=2, value=count)
            ws.cell(row=row, column=3, value=f"{round(count/total*100, 1)}%")
            row += 1

        if category_counts:
            chart = BarChart()
            chart.title = "Incidents by Attack Category"
            chart.style = 10
            data_ref = Reference(ws, min_col=2, min_row=3, max_row=row - 1)
            cats_ref = Reference(ws, min_col=1, min_row=4, max_row=row - 1)
            chart.add_data(data_ref, titles_from_data=True)
            chart.set_categories(cats_ref)
            chart.height = 10
            chart.width = 18
            ws.add_chart(chart, "E3")

        for col, width in zip("ABC", [30, 16, 14]):
            ws.column_dimensions[col].width = width

    def generate(self, data: Dict[str, Any], output_path: Path) -> None:
        wb = Workbook()
        self._build_summary_sheet(wb, data)
        self._build_incidents_sheet(wb, data.get("incidents", []))
        self._build_trends_sheet(wb, data)

        wb.save(str(output_path))
        logger.info(f"Excel report generated at {output_path}")