import pytest
from datetime import datetime, timedelta
from unittest.mock import MagicMock

from app.api.dashboard import (
    calculate_security_posture_score,
    get_maturity_level,
    parse_date_range,
)
from app.config import settings


class TestParseDateRange:

    def test_parse_date_range_defaults_to_90_days(self):
        start, end = parse_date_range(None, None)
        delta = end - start
        assert 89 <= delta.days <= 91

    def test_parse_date_range_explicit_dates(self):
        start, end = parse_date_range("2026-01-01", "2026-01-31")
        assert start == datetime(2026, 1, 1)
        assert end == datetime(2026, 1, 31)

    def test_parse_date_range_invalid_format_raises(self):
        from fastapi import HTTPException
        with pytest.raises(HTTPException):
            parse_date_range("not-a-date", None)


class TestSecurityPostureScore:

    def test_perfect_metrics_yield_high_score(self):
        metrics = {
            "detection_rate": 100,
            "mttd_hours": 0.3,
            "mttr_hours": 1.0,
            "false_positive_rate": 2,
            "closure_rate": 100,
        }
        score = calculate_security_posture_score(metrics)
        assert score >= 90

    def test_poor_metrics_yield_low_score(self):
        metrics = {
            "detection_rate": 20,
            "mttd_hours": 10,
            "mttr_hours": 48,
            "false_positive_rate": 60,
            "closure_rate": 10,
        }
        score = calculate_security_posture_score(metrics)
        assert score <= 30

    def test_score_is_bounded_0_to_100(self):
        metrics = {"detection_rate": 0, "mttd_hours": 999, "mttr_hours": 999, "false_positive_rate": 100, "closure_rate": 0}
        score = calculate_security_posture_score(metrics)
        assert 0 <= score <= 100

        metrics2 = {"detection_rate": 100, "mttd_hours": 0, "mttr_hours": 0, "false_positive_rate": 0, "closure_rate": 100}
        score2 = calculate_security_posture_score(metrics2)
        assert 0 <= score2 <= 100

    def test_missing_metrics_handled_gracefully(self):
        score = calculate_security_posture_score({})
        assert isinstance(score, int)
        assert 0 <= score <= 100

    def test_mttd_thresholds_affect_score(self):
        base_metrics = {"detection_rate": 80, "mttr_hours": 4, "false_positive_rate": 10, "closure_rate": 90}
        score_fast = calculate_security_posture_score({**base_metrics, "mttd_hours": 0.4})
        score_slow = calculate_security_posture_score({**base_metrics, "mttd_hours": 8})
        assert score_fast > score_slow

    def test_false_positive_rate_affects_score(self):
        base_metrics = {"detection_rate": 80, "mttd_hours": 1, "mttr_hours": 4, "closure_rate": 90}
        score_low_fp = calculate_security_posture_score({**base_metrics, "false_positive_rate": 3})
        score_high_fp = calculate_security_posture_score({**base_metrics, "false_positive_rate": 50})
        assert score_low_fp > score_high_fp


class TestMaturityLevel:

    def test_maturity_level_initial(self):
        level = get_maturity_level(10)
        assert level == "Initial"

    def test_maturity_level_developing(self):
        level = get_maturity_level(30)
        assert level == "Developing"

    def test_maturity_level_defined(self):
        level = get_maturity_level(50)
        assert level == "Defined"

    def test_maturity_level_managed(self):
        level = get_maturity_level(70)
        assert level == "Managed"

    def test_maturity_level_optimizing(self):
        level = get_maturity_level(90)
        assert level == "Optimizing"

    def test_maturity_level_boundary_values(self):
        assert get_maturity_level(20) == "Initial"
        assert get_maturity_level(21) == "Developing"
        assert get_maturity_level(40) == "Developing"
        assert get_maturity_level(41) == "Defined"

    def test_maturity_level_zero(self):
        assert get_maturity_level(0) == "Initial"

    def test_maturity_level_max(self):
        assert get_maturity_level(100) == "Optimizing"


class TestMTTDMTTRCalculation:

    def _make_incident(self, detected_at, responded_at=None, resolved_at=None, false_positive=False):
        incident = MagicMock()
        incident.detected_at = detected_at
        incident.responded_at = responded_at
        incident.resolved_at = resolved_at
        incident.false_positive = false_positive
        return incident

    def test_mttd_basic_calculation(self):
        from app.api.dashboard import calculate_mttd

        mock_db = MagicMock()
        detected = datetime(2026, 1, 15, 10, 0)
        responded = datetime(2026, 1, 15, 11, 30)
        incident = self._make_incident(detected, responded_at=responded)

        mock_query = MagicMock()
        mock_query.filter.return_value.all.return_value = [incident]
        mock_db.query.return_value = mock_query

        result = calculate_mttd(mock_db, detected - timedelta(days=1), responded + timedelta(days=1))
        assert result == 1.5

    def test_mttd_no_incidents_returns_zero(self):
        from app.api.dashboard import calculate_mttd

        mock_db = MagicMock()
        mock_query = MagicMock()
        mock_query.filter.return_value.all.return_value = []
        mock_db.query.return_value = mock_query

        result = calculate_mttd(mock_db, datetime(2026, 1, 1), datetime(2026, 1, 31))
        assert result == 0.0

    def test_mttr_basic_calculation(self):
        from app.api.dashboard import calculate_mttr

        mock_db = MagicMock()
        detected = datetime(2026, 1, 15, 10, 0)
        resolved = datetime(2026, 1, 15, 14, 0)
        incident = self._make_incident(detected, resolved_at=resolved)

        mock_query = MagicMock()
        mock_query.filter.return_value.all.return_value = [incident]
        mock_db.query.return_value = mock_query

        result = calculate_mttr(mock_db, detected - timedelta(days=1), resolved + timedelta(days=1))
        assert result == 4.0


class TestSettingsThresholds:

    def test_mttd_target_is_positive(self):
        assert settings.MTTD_TARGET_HOURS > 0

    def test_mttr_target_is_positive(self):
        assert settings.MTTR_TARGET_HOURS > 0

    def test_false_positive_target_in_valid_range(self):
        assert 0 <= settings.FALSE_POSITIVE_TARGET_PCT <= 100

    def test_closure_rate_target_in_valid_range(self):
        assert 0 <= settings.CLOSURE_RATE_TARGET_PCT <= 100

    def test_maturity_thresholds_cover_full_range(self):
        thresholds = settings.SOC_MATURITY_THRESHOLDS
        all_ranges = sorted(thresholds.values(), key=lambda x: x[0])
        assert all_ranges[0][0] == 0
        assert all_ranges[-1][1] == 100


class TestRiskScoring:

    def setup_method(self):
        from app.services.ai.risk_scorer import RiskScorer
        self.scorer = RiskScorer()

    def _make_incident(self, severity="medium", data_breach=False, requires_patching=False, status="open", escalated=False, confidence_score=None, detected_at=None):
        incident = MagicMock()
        incident.severity = severity
        incident.data_breach = data_breach
        incident.requires_patching = requires_patching
        incident.status = status
        incident.escalated = escalated
        incident.confidence_score = confidence_score
        incident.detected_at = detected_at or datetime(2026, 1, 15)
        return incident

    def test_empty_incidents_returns_zero_risk(self):
        result = self.scorer.score([])
        assert result["overall_risk_score"] == 0.0
        assert result["risk_level"] == "Low"

    def test_all_critical_incidents_high_risk(self):
        incidents = [self._make_incident(severity="critical") for _ in range(10)]
        result = self.scorer.score(incidents)
        assert result["overall_risk_score"] >= 5.0

    def test_all_low_severity_low_risk(self):
        incidents = [self._make_incident(severity="low", status="closed") for _ in range(10)]
        result = self.scorer.score(incidents)
        assert result["overall_risk_score"] < 5.0

    def test_data_breach_increases_risk(self):
        incidents_no_breach = [self._make_incident(severity="medium") for _ in range(5)]
        incidents_with_breach = [self._make_incident(severity="medium", data_breach=True) for _ in range(5)]

        score_no_breach = self.scorer.score(incidents_no_breach)["overall_risk_score"]
        score_with_breach = self.scorer.score(incidents_with_breach)["overall_risk_score"]

        assert score_with_breach > score_no_breach

    def test_risk_level_classification_critical(self):
        incidents = [self._make_incident(severity="critical", data_breach=True) for _ in range(10)]
        result = self.scorer.score(incidents)
        assert result["risk_level"] in ["Critical", "High"]

    def test_risk_score_components_present(self):
        incidents = [self._make_incident(severity="high") for _ in range(5)]
        result = self.scorer.score(incidents)
        assert "severity" in result["risk_components"]
        assert "breach" in result["risk_components"]
        assert "exposure" in result["risk_components"]


class TestMaturityAssessment:

    def setup_method(self):
        from app.services.ai.maturity_assessor import MaturityAssessor
        self.assessor = MaturityAssessor()

    def test_empty_metrics_returns_low_score(self):
        result = self.assessor.assess({"total": 0})
        assert result["overall_maturity_score"] <= 50

    def test_good_metrics_yield_higher_score(self):
        metrics = {
            "total": 100,
            "false_positive_rate": 5,
            "closure_rate": 98,
            "top_categories": [("Malware", 20), ("Phishing", 15), ("Brute Force", 10)],
        }
        result = self.assessor.assess(metrics)
        assert result["overall_maturity_score"] >= 50

    def test_six_dimensions_returned(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 80, "top_categories": []}
        result = self.assessor.assess(metrics)
        assert len(result["dimensions"]) == 6

    def test_dimension_scores_bounded(self):
        metrics = {"total": 50, "false_positive_rate": 10, "closure_rate": 80, "top_categories": []}
        result = self.assessor.assess(metrics)
        for dim in result["dimensions"]:
            assert 0 <= dim["current_score"] <= 100