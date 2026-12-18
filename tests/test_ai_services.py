import pytest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from app.services.ai.groq_client import GroqClient
from app.services.ai.executive_summary import ExecutiveSummaryGenerator
from app.services.ai.threat_intelligence import ThreatIntelligenceGenerator
from app.services.ai.remediation_engine import RemediationEngine
from app.services.ai.maturity_assessor import MaturityAssessor
from app.services.ai.risk_scorer import RiskScorer
from app.services.ai.narrative_generator import NarrativeGenerator
from app.services.ai.compliance_mapper import ComplianceMapper


def make_incident(
    incident_id="INC-001", severity="high", status="open", attack_category="Malware",
    affected_host="HOST-1", affected_user="user1", source_ip="10.0.0.5",
    mitre_tactic="Initial Access", mitre_technique="Phishing", mitre_technique_id="T1566",
    false_positive=False, data_breach=False, requires_patching=False, escalated=False,
    confidence_score=80.0, risk_score=5.0, cve_ids=None, rule_name="Test Rule",
    detected_at=None, responded_at=None, resolved_at=None, contained_at=None, closed_at=None,
    mttd_hours=0.5, mttr_hours=3.0, root_cause=None, lessons_learned=None,
):
    incident = MagicMock()
    incident.incident_id = incident_id
    incident.severity = severity
    incident.status = status
    incident.attack_category = attack_category
    incident.affected_host = affected_host
    incident.affected_user = affected_user
    incident.source_ip = source_ip
    incident.destination_ip = "192.168.1.10"
    incident.mitre_tactic = mitre_tactic
    incident.mitre_technique = mitre_technique
    incident.mitre_technique_id = mitre_technique_id
    incident.false_positive = false_positive
    incident.data_breach = data_breach
    incident.requires_patching = requires_patching
    incident.escalated = escalated
    incident.confidence_score = confidence_score
    incident.risk_score = risk_score
    incident.cve_ids = cve_ids
    incident.rule_name = rule_name
    incident.source_tool = "test_tool"
    incident.affected_asset = "test-asset"
    incident.detected_at = detected_at or datetime(2026, 1, 15, 10, 0)
    incident.responded_at = responded_at
    incident.resolved_at = resolved_at
    incident.contained_at = contained_at
    incident.closed_at = closed_at
    incident.mttd_hours = mttd_hours
    incident.mttr_hours = mttr_hours
    incident.root_cause = root_cause
    incident.lessons_learned = lessons_learned
    incident.title = f"Test incident {incident_id}"
    incident.description = "Test incident description"
    return incident


class TestGroqClient:

    def test_is_configured_false_without_key(self):
        client = GroqClient()
        client.api_key = ""
        assert client.is_configured() is False

    def test_is_configured_true_with_key(self):
        client = GroqClient()
        client.api_key = "test-key-123"
        assert client.is_configured() is True

    def test_chat_completion_returns_none_when_not_configured(self):
        client = GroqClient()
        client.api_key = ""
        result = client.chat_completion("system", "user prompt")
        assert result is None

    def test_chat_completion_json_returns_none_when_not_configured(self):
        client = GroqClient()
        client.api_key = ""
        result = client.chat_completion_json("system", "user prompt")
        assert result is None

    def test_chat_completion_json_strips_markdown_fences(self):
        client = GroqClient()
        client.api_key = "test-key"
        with patch.object(client, "chat_completion", return_value='```json\n{"key": "value"}\n```'):
            result = client.chat_completion_json("system", "user")
            assert result == {"key": "value"}

    def test_chat_completion_json_invalid_json_returns_none(self):
        client = GroqClient()
        client.api_key = "test-key"
        with patch.object(client, "chat_completion", return_value="not valid json{{{"):
            result = client.chat_completion_json("system", "user")
            assert result is None


class TestExecutiveSummaryGenerator:

    def setup_method(self):
        self.generator = ExecutiveSummaryGenerator()
        self.generator.groq.api_key = ""

    def test_generate_with_no_incidents(self):
        result = self.generator.generate(metrics={"total": 0})
        assert "No security incidents" in result["summary"]
        assert result["risk_level"] == "Low"

    def test_generate_with_incidents_produces_summary(self):
        metrics = {
            "total": 50, "critical": 5, "high": 10,
            "false_positive_rate": 12.0, "closure_rate": 88.0,
            "top_categories": [("Malware", 20), ("Phishing", 15)],
        }
        result = self.generator.generate(metrics=metrics)
        assert len(result["summary"]) > 0
        assert "50" in result["summary"]

    def test_risk_level_critical_with_high_critical_ratio(self):
        metrics = {"total": 10, "critical": 6, "high": 2, "false_positive_rate": 5, "closure_rate": 90, "top_categories": []}
        result = self.generator.generate(metrics=metrics)
        assert result["risk_level"] == "Critical"

    def test_risk_level_low_with_no_severe_incidents(self):
        metrics = {"total": 10, "critical": 0, "high": 0, "false_positive_rate": 5, "closure_rate": 95, "top_categories": []}
        result = self.generator.generate(metrics=metrics)
        assert result["risk_level"] == "Low"

    def test_recommendations_included_when_requested(self):
        metrics = {"total": 10, "critical": 1, "high": 1, "false_positive_rate": 30, "closure_rate": 60, "top_categories": []}
        result = self.generator.generate(metrics=metrics, include_recommendations=True)
        assert len(result["recommendations"]) > 0

    def test_recommendations_excluded_when_not_requested(self):
        metrics = {"total": 10, "critical": 1, "high": 1, "false_positive_rate": 5, "closure_rate": 95, "top_categories": []}
        result = self.generator.generate(metrics=metrics, include_recommendations=False)
        assert result["recommendations"] == []


class TestThreatIntelligenceGenerator:

    def setup_method(self):
        self.generator = ThreatIntelligenceGenerator()
        self.generator.groq.api_key = ""

    def test_generate_with_no_incidents(self):
        result = self.generator.generate(incidents=[])
        assert "No significant threat activity" in result["threat_landscape"]

    def test_generate_with_incidents(self):
        incidents = [make_incident(attack_category="Ransomware") for _ in range(5)]
        result = self.generator.generate(incidents=incidents)
        assert len(result["threat_landscape"]) > 0
        assert "emerging_threats" in result

    def test_emerging_threats_detects_ransomware(self):
        incidents = [make_incident(attack_category="Ransomware") for _ in range(3)]
        result = self.generator.generate(incidents=incidents)
        assert any("Ransomware" in t for t in result["emerging_threats"])

    def test_mitre_insights_when_included(self):
        incidents = [make_incident(mitre_tactic="Credential Access") for _ in range(3)]
        result = self.generator.generate(incidents=incidents, include_mitre=True)
        assert len(result["mitre_tactic_insights"]) > 0

    def test_mitre_insights_excluded(self):
        incidents = [make_incident() for _ in range(3)]
        result = self.generator.generate(incidents=incidents, include_mitre=False)
        assert result["mitre_tactic_insights"] == []

    def test_severity_outlook_elevated_with_high_severity_ratio(self):
        incidents = [make_incident(severity="critical") for _ in range(10)]
        result = self.generator.generate(incidents=incidents)
        assert result["threat_severity_outlook"] in ["Elevated", "Deteriorating"]


class TestRemediationEngine:

    def setup_method(self):
        self.engine = RemediationEngine()
        self.engine.groq.api_key = ""

    def test_generate_with_no_incidents(self):
        result = self.engine.generate(incidents=[])
        assert result["total_recommendations"] == 0

    def test_generate_with_incidents_produces_recommendations(self):
        incidents = [make_incident(attack_category="Phishing") for _ in range(10)]
        result = self.engine.generate(incidents=incidents)
        assert result["total_recommendations"] > 0
        assert len(result["critical_actions"]) > 0

    def test_quick_wins_included_when_requested(self):
        incidents = [make_incident() for _ in range(5)]
        result = self.engine.generate(incidents=incidents, include_quick_wins=True)
        assert len(result["quick_wins"]) > 0

    def test_quick_wins_excluded(self):
        incidents = [make_incident() for _ in range(5)]
        result = self.engine.generate(incidents=incidents, include_quick_wins=False)
        assert result["quick_wins"] == []

    def test_long_term_excluded(self):
        incidents = [make_incident() for _ in range(5)]
        result = self.engine.generate(incidents=incidents, include_long_term=False)
        assert result["long_term_improvements"] == []

    def test_known_category_uses_library_template(self):
        incidents = [make_incident(attack_category="Ransomware") for _ in range(5)]
        result = self.engine.generate(incidents=incidents)
        titles = [a["title"] for a in result["critical_actions"]]
        assert any("ransomware" in t.lower() for t in titles)

    def test_roadmap_text_generated(self):
        incidents = [make_incident() for _ in range(5)]
        result = self.engine.generate(incidents=incidents)
        assert len(result["implementation_roadmap"]) > 0


class TestMaturityAssessor:

    def setup_method(self):
        self.assessor = MaturityAssessor()
        self.assessor.groq.api_key = ""

    def test_assess_returns_six_dimensions(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 85, "top_categories": [("Malware", 10)]}
        result = self.assessor.assess(metrics)
        assert len(result["dimensions"]) == 6

    def test_assess_overall_score_bounded(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 85, "top_categories": []}
        result = self.assessor.assess(metrics)
        assert 0 <= result["overall_maturity_score"] <= 100

    def test_assess_with_roadmap(self):
        metrics = {"total": 50, "false_positive_rate": 30, "closure_rate": 50, "top_categories": []}
        result = self.assessor.assess(metrics, include_roadmap=True)
        assert result["improvement_roadmap"] is not None

    def test_assess_without_roadmap(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 85, "top_categories": []}
        result = self.assessor.assess(metrics, include_roadmap=False)
        assert result["improvement_roadmap"] is None

    def test_assess_with_target_level_estimate(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 85, "top_categories": []}
        result = self.assessor.assess(metrics, target_level="optimizing")
        assert result["estimated_time_to_target"] is not None


class TestRiskScorerComponents:

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_severity_component_calculation(self):
        incidents = [make_incident(severity="critical") for _ in range(5)]
        score = self.scorer._calculate_severity_component(incidents)
        assert score == 10.0

    def test_breach_component_with_no_breaches(self):
        incidents = [make_incident(data_breach=False) for _ in range(5)]
        score = self.scorer._calculate_breach_component(incidents)
        assert score == 0.0

    def test_mitigation_priority_not_empty_with_high_components(self):
        incidents = [make_incident(severity="critical", data_breach=True, requires_patching=True) for _ in range(5)]
        result = self.scorer.score(incidents)
        assert len(result["mitigation_priority"]) > 0


class TestNarrativeGenerator:

    def setup_method(self):
        self.generator = NarrativeGenerator()
        self.generator.groq.api_key = ""

    def test_generate_narrative_basic(self):
        incident = make_incident(severity="critical", attack_category="Ransomware")
        result = self.generator.generate(incident)
        assert len(result["narrative"]) > 0
        assert "CRITICAL" in result["narrative"]

    def test_timeline_summary_included(self):
        incident = make_incident(responded_at=datetime(2026, 1, 15, 11, 0))
        result = self.generator.generate(incident, include_timeline=True)
        assert result["timeline_summary"] is not None

    def test_timeline_summary_excluded(self):
        incident = make_incident()
        result = self.generator.generate(incident, include_timeline=False)
        assert result["timeline_summary"] is None

    def test_root_cause_uses_existing_if_present(self):
        incident = make_incident(root_cause="Misconfigured firewall rule")
        result = self.generator.generate(incident, include_root_cause=True)
        assert result["root_cause_analysis"] == "Misconfigured firewall rule"

    def test_root_cause_template_for_known_category(self):
        incident = make_incident(attack_category="Phishing", root_cause=None)
        result = self.generator.generate(incident, include_root_cause=True)
        assert "phishing" in result["root_cause_analysis"].lower() or "email" in result["root_cause_analysis"].lower()

    def test_prevention_steps_not_empty(self):
        incident = make_incident(attack_category="Brute Force")
        result = self.generator.generate(incident)
        assert len(result["prevention_steps"]) > 0

    def test_data_breach_mentioned_for_executive_audience(self):
        incident = make_incident(data_breach=True)
        result = self.generator.generate(incident, audience="executive")
        assert "data exposure" in result["narrative"].lower() or "breach" in result["narrative"].lower()


class TestComplianceMapper:

    def setup_method(self):
        self.mapper = ComplianceMapper()
        self.mapper.groq.api_key = ""

    def test_map_compliance_basic(self):
        incidents = [make_incident(attack_category="Malware") for _ in range(5)]
        result = self.mapper.map_compliance(incidents=incidents, frameworks=["NIST CSF"])
        assert len(result["mappings"]) == 1
        assert result["mappings"][0]["framework"] == "NIST CSF"

    def test_map_compliance_multiple_frameworks(self):
        incidents = [make_incident(attack_category="Phishing") for _ in range(5)]
        result = self.mapper.map_compliance(incidents=incidents, frameworks=["NIST CSF", "ISO 27001", "CIS Controls"])
        assert len(result["mappings"]) == 3

    def test_coverage_percentage_calculated(self):
        incidents = [make_incident(attack_category="Brute Force") for _ in range(5)]
        result = self.mapper.map_compliance(incidents=incidents, frameworks=["NIST CSF"])
        assert 0 <= result["mappings"][0]["coverage_percentage"] <= 100

    def test_empty_incidents_zero_coverage(self):
        result = self.mapper.map_compliance(incidents=[], frameworks=["NIST CSF"])
        assert result["mappings"][0]["coverage_percentage"] == 0

    def test_critical_gaps_identified_with_unresolved_critical(self):
        incidents = [make_incident(severity="critical", status="open") for _ in range(3)]
        result = self.mapper.map_compliance(incidents=incidents, frameworks=["NIST CSF"], include_gap_analysis=True)
        assert len(result["critical_gaps"]) > 0

    def test_remediation_priorities_excluded(self):
        incidents = [make_incident() for _ in range(3)]
        result = self.mapper.map_compliance(incidents=incidents, frameworks=["NIST CSF"], include_remediation=False)
        assert result["remediation_priorities"] == []