import pytest
from pathlib import Path
from datetime import datetime, timedelta
from unittest.mock import MagicMock
import tempfile
import os

from app.services.reports.quarterly_report import QuarterlyReportBuilder
from app.services.reports.halfyearly_report import HalfYearlyReportBuilder
from app.services.reports.executive_report import ExecutiveReportBuilder
from app.services.reports.risk_assessment import RiskAssessmentReportBuilder
from app.services.reports.management_dashboard import ManagementDashboardReportBuilder
from app.services.reports.pdf_generator import PDFGenerator
from app.services.reports.docx_generator import DOCXGenerator
from app.services.reports.excel_generator import ExcelGenerator


@pytest.fixture
def temp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


def make_incident(
    incident_id="INC-001", severity="high", status="resolved", attack_category="Malware",
    affected_host="HOST-1", affected_user="user1", source_ip="10.0.0.5", destination_ip="192.168.1.10",
    assigned_analyst="analyst1", assigned_team="Team A", false_positive=False, data_breach=False,
    requires_patching=False, escalated=False, risk_score=5.0, confidence_score=80.0,
    detected_at=None, responded_at=None, resolved_at=None, mttd_hours=0.5, mttr_hours=3.0,
    mitre_tactic="Initial Access", mitre_technique="Phishing", mitre_technique_id="T1566",
    rule_name="Test Rule", source_tool="test_tool", cve_ids=None, root_cause=None, lessons_learned=None,
):
    incident = MagicMock()
    incident.incident_id = incident_id
    incident.title = f"Test incident {incident_id}"
    incident.severity = severity
    incident.status = status
    incident.attack_category = attack_category
    incident.affected_host = affected_host
    incident.affected_user = affected_user
    incident.source_ip = source_ip
    incident.destination_ip = destination_ip
    incident.assigned_analyst = assigned_analyst
    incident.assigned_team = assigned_team
    incident.false_positive = false_positive
    incident.data_breach = data_breach
    incident.requires_patching = requires_patching
    incident.escalated = escalated
    incident.risk_score = risk_score
    incident.confidence_score = confidence_score
    incident.detected_at = detected_at or (datetime.utcnow() - timedelta(days=10))
    incident.responded_at = responded_at or (incident.detected_at + timedelta(minutes=30))
    incident.resolved_at = resolved_at or (incident.detected_at + timedelta(hours=3))
    incident.mttd_hours = mttd_hours
    incident.mttr_hours = mttr_hours
    incident.mitre_tactic = mitre_tactic
    incident.mitre_technique = mitre_technique
    incident.mitre_technique_id = mitre_technique_id
    incident.rule_name = rule_name
    incident.source_tool = source_tool
    incident.cve_ids = cve_ids
    incident.root_cause = root_cause
    incident.lessons_learned = lessons_learned
    return incident


class TestQuarterlyReportBuilder:

    def setup_method(self):
        self.builder = QuarterlyReportBuilder()
        self.period_start = datetime.utcnow() - timedelta(days=90)
        self.period_end = datetime.utcnow()

    def test_build_report_data_with_incidents(self):
        incidents = [make_incident(severity="critical") for _ in range(5)] + [make_incident(severity="low") for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["total_incidents"] == 10
        assert data["critical"] == 5
        assert data["report_type"] == "quarterly_ir"

    def test_build_report_data_empty_incidents(self):
        data = self.builder.build_report_data([], self.period_start, self.period_end)
        assert data["total_incidents"] == 0
        assert data["closure_rate"] == 0

    def test_posture_score_bounded(self):
        incidents = [make_incident() for _ in range(20)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert 0 <= data["posture_score"] <= 100

    def test_monthly_breakdown_covers_period(self):
        incidents = [make_incident() for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert len(data["monthly_breakdown"]) >= 3

    def test_maturity_from_score_mapping(self):
        assert self.builder._maturity_from_score(95) == "Optimizing"
        assert self.builder._maturity_from_score(70) == "Managed"
        assert self.builder._maturity_from_score(50) == "Defined"
        assert self.builder._maturity_from_score(30) == "Developing"
        assert self.builder._maturity_from_score(5) == "Initial"

    def test_narrative_with_no_incidents(self):
        data = self.builder.build_report_data([], self.period_start, self.period_end)
        narrative = self.builder.build_incident_response_narrative(data)
        assert "No security incidents" in narrative

    def test_narrative_with_incidents(self):
        incidents = [make_incident() for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        narrative = self.builder.build_incident_response_narrative(data)
        assert "10" in narrative


class TestHalfYearlyReportBuilder:

    def setup_method(self):
        self.builder = HalfYearlyReportBuilder()
        self.period_start = datetime.utcnow() - timedelta(days=180)
        self.period_end = datetime.utcnow()

    def test_build_report_data(self):
        incidents = [make_incident(assigned_analyst=f"analyst{i % 3}") for i in range(15)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["total_incidents"] == 15
        assert data["report_type"] == "halfyearly_soc"

    def test_analyst_performance_aggregation(self):
        incidents = [make_incident(assigned_analyst="alice") for _ in range(5)] + [make_incident(assigned_analyst="bob") for _ in range(3)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        analysts = {a["analyst"]: a for a in data["analyst_performance"]}
        assert analysts["alice"]["total_assigned"] == 5
        assert analysts["bob"]["total_assigned"] == 3

    def test_category_trends_sorted_by_count(self):
        incidents = [make_incident(attack_category="Malware") for _ in range(8)] + [make_incident(attack_category="Phishing") for _ in range(3)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["category_trends"][0]["category"] == "Malware"

    def test_efficacy_metrics_present(self):
        incidents = [make_incident(escalated=True) for _ in range(3)] + [make_incident(escalated=False) for _ in range(7)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["efficacy_metrics"]["escalation_rate"] == 30.0

    def test_narrative_mentions_top_category(self):
        incidents = [make_incident(attack_category="Ransomware") for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        narrative = self.builder.build_soc_efficacy_narrative(data)
        assert "Ransomware" in narrative


class TestExecutiveReportBuilder:

    def setup_method(self):
        self.builder = ExecutiveReportBuilder()
        self.period_start = datetime.utcnow() - timedelta(days=90)
        self.period_end = datetime.utcnow()

    def test_build_report_data(self):
        incidents = [make_incident() for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["report_type"] == "executive_security"
        assert data["total_incidents"] == 10

    def test_business_risk_summary_flags_data_breach(self):
        incidents = [make_incident(data_breach=True) for _ in range(2)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert "data exposure" in data["business_risk_summary"].lower()

    def test_business_risk_summary_no_critical_no_breach(self):
        incidents = [make_incident(severity="low", data_breach=False) for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert "No critical" in data["business_risk_summary"]

    def test_key_highlights_not_empty(self):
        incidents = [make_incident() for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert len(data["key_highlights"]) > 0

    def test_narrative_with_no_incidents(self):
        data = self.builder.build_report_data([], self.period_start, self.period_end)
        narrative = self.builder.build_executive_narrative(data)
        assert "minimal" in narrative.lower() or "no security" in narrative.lower()


class TestRiskAssessmentReportBuilder:

    def setup_method(self):
        self.builder = RiskAssessmentReportBuilder()
        self.period_start = datetime.utcnow() - timedelta(days=90)
        self.period_end = datetime.utcnow()

    def test_build_report_data(self):
        incidents = [make_incident(severity="critical") for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["report_type"] == "risk_assessment"
        assert data["overall_risk_score"] > 0

    def test_risk_score_bounded(self):
        incidents = [make_incident(severity="critical", data_breach=True) for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert 0 <= data["overall_risk_score"] <= 10

    def test_risk_level_classification(self):
        incidents = [make_incident(severity="critical", data_breach=True) for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["risk_level"] in ["Critical", "High", "Medium", "Low"]

    def test_unresolved_critical_count(self):
        incidents = [make_incident(severity="critical", status="open") for _ in range(3)] + [make_incident(severity="critical", status="closed") for _ in range(2)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["unresolved_critical_count"] == 3

    def test_top_risk_assets_ranked(self):
        incidents = [make_incident(affected_host="critical-server", severity="critical") for _ in range(3)]
        incidents += [make_incident(affected_host="low-priority-server", severity="low") for _ in range(3)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["top_risk_assets"][0]["asset"] == "critical-server"

    def test_narrative_no_incidents(self):
        data = self.builder.build_report_data([], self.period_start, self.period_end)
        narrative = self.builder.build_risk_narrative(data)
        assert "minimal" in narrative.lower()


class TestManagementDashboardReportBuilder:

    def setup_method(self):
        self.builder = ManagementDashboardReportBuilder()
        self.period_start = datetime.utcnow() - timedelta(days=30)
        self.period_end = datetime.utcnow()

    def test_build_report_data(self):
        incidents = [make_incident() for _ in range(8)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["report_type"] == "management_dashboard"

    def test_team_workload_aggregation(self):
        incidents = [make_incident(assigned_team="Team A") for _ in range(5)] + [make_incident(assigned_team="Team B") for _ in range(2)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        teams = {t["team"]: t for t in data["team_workload"]}
        assert teams["Team A"]["total"] == 5

    def test_sla_compliance_calculation(self):
        incidents = [make_incident(mttr_hours=2.0) for _ in range(5)] + [make_incident(mttr_hours=10.0) for _ in range(5)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        assert data["sla_compliance"]["within_sla"] == 5

    def test_operational_summary_no_incidents(self):
        data = self.builder.build_report_data([], self.period_start, self.period_end)
        assert "No incident activity" in data["operational_summary"]

    def test_narrative_mentions_top_team(self):
        incidents = [make_incident(assigned_team="Alpha Team") for _ in range(10)]
        data = self.builder.build_report_data(incidents, self.period_start, self.period_end)
        narrative = self.builder.build_management_narrative(data)
        assert "Alpha Team" in narrative


class TestPDFGenerator:

    def setup_method(self):
        self.generator = PDFGenerator()

    def _minimal_data(self, incidents=None):
        return {
            "report_id": "test-report",
            "report_type": "quarterly_ir",
            "period_start": datetime.utcnow() - timedelta(days=90),
            "period_end": datetime.utcnow(),
            "total_incidents": len(incidents) if incidents else 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "false_positive_rate": 0, "closure_rate": 0, "detection_rate": 0,
            "mttd_hours": 0, "mttr_hours": 0, "posture_score": 50,
            "maturity_level": "Defined",
            "incidents": incidents or [],
            "options": {
                "include_charts": True, "include_executive_summary": True,
                "include_recommendations": True, "include_compliance": True,
            },
        }

    def test_generate_creates_valid_pdf_file(self, temp_dir):
        data = self._minimal_data()
        output_path = temp_dir / "test.pdf"
        self.generator.generate(data, output_path)
        assert output_path.exists()
        assert output_path.stat().st_size > 0

    def test_generate_pdf_starts_with_pdf_header(self, temp_dir):
        data = self._minimal_data()
        output_path = temp_dir / "test.pdf"
        self.generator.generate(data, output_path)
        with open(output_path, "rb") as f:
            header = f.read(5)
        assert header == b"%PDF-"

    def test_generate_with_incidents(self, temp_dir):
        incidents = [make_incident() for _ in range(5)]
        data = self._minimal_data(incidents)
        output_path = temp_dir / "test_with_incidents.pdf"
        self.generator.generate(data, output_path)
        assert output_path.stat().st_size > 0

    def test_generate_to_buffer(self):
        import io
        data = self._minimal_data()
        buffer = io.BytesIO()
        self.generator.generate_to_buffer(data, buffer)
        buffer.seek(0)
        content = buffer.read()
        assert content.startswith(b"%PDF-")


class TestDOCXGenerator:

    def setup_method(self):
        self.generator = DOCXGenerator()

    def _minimal_data(self, incidents=None):
        return {
            "report_type": "executive_security",
            "period_start": datetime.utcnow() - timedelta(days=90),
            "period_end": datetime.utcnow(),
            "total_incidents": len(incidents) if incidents else 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "false_positive_rate": 0, "closure_rate": 0, "detection_rate": 0,
            "mttd_hours": 0, "mttr_hours": 0, "posture_score": 50,
            "maturity_level": "Defined",
            "incidents": incidents or [],
            "options": {
                "include_executive_summary": True, "include_recommendations": True,
                "include_compliance": True,
            },
        }

    def test_generate_creates_valid_docx_file(self, temp_dir):
        data = self._minimal_data()
        output_path = temp_dir / "test.docx"
        self.generator.generate(data, output_path)
        assert output_path.exists()
        assert output_path.stat().st_size > 0

    def test_generate_docx_is_valid_zip(self, temp_dir):
        import zipfile
        data = self._minimal_data()
        output_path = temp_dir / "test.docx"
        self.generator.generate(data, output_path)
        assert zipfile.is_zipfile(output_path)

    def test_generate_with_incidents_table(self, temp_dir):
        incidents = [make_incident() for _ in range(3)]
        data = self._minimal_data(incidents)
        output_path = temp_dir / "test_incidents.docx"
        self.generator.generate(data, output_path)
        assert output_path.stat().st_size > 0


class TestExcelGenerator:

    def setup_method(self):
        self.generator = ExcelGenerator()

    def _minimal_data(self, incidents=None):
        return {
            "report_type": "management_dashboard",
            "period_start": datetime.utcnow() - timedelta(days=30),
            "period_end": datetime.utcnow(),
            "total_incidents": len(incidents) if incidents else 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "false_positive_rate": 0, "closure_rate": 0, "detection_rate": 0,
            "mttd_hours": 0, "mttr_hours": 0, "posture_score": 50,
            "maturity_level": "Defined",
            "incidents": incidents or [],
        }

    def test_generate_creates_valid_xlsx_file(self, temp_dir):
        data = self._minimal_data()
        output_path = temp_dir / "test.xlsx"
        self.generator.generate(data, output_path)
        assert output_path.exists()
        assert output_path.stat().st_size > 0

    def test_generate_xlsx_is_valid_zip(self, temp_dir):
        import zipfile
        data = self._minimal_data()
        output_path = temp_dir / "test.xlsx"
        self.generator.generate(data, output_path)
        assert zipfile.is_zipfile(output_path)

    def test_generate_with_incidents_creates_three_sheets(self, temp_dir):
        from openpyxl import load_workbook
        incidents = [make_incident() for _ in range(5)]
        data = self._minimal_data(incidents)
        output_path = temp_dir / "test_full.xlsx"
        self.generator.generate(data, output_path)

        wb = load_workbook(output_path)
        assert "Summary" in wb.sheetnames
        assert "Incidents" in wb.sheetnames
        assert "Trends & Categories" in wb.sheetnames

    def test_incidents_sheet_row_count_matches(self, temp_dir):
        from openpyxl import load_workbook
        incidents = [make_incident(incident_id=f"INC-{i:03d}") for i in range(7)]
        data = self._minimal_data(incidents)
        output_path = temp_dir / "test_rows.xlsx"
        self.generator.generate(data, output_path)

        wb = load_workbook(output_path)
        ws = wb["Incidents"]
        assert ws.max_row == 8