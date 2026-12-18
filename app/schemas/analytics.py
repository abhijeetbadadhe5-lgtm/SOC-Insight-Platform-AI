from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime


class DateRangeRequest(BaseModel):
    date_from: Optional[str] = None
    date_to: Optional[str] = None

    @field_validator("date_from", "date_to")
    @classmethod
    def validate_date(cls, v):
        if v is None:
            return v
        try:
            datetime.fromisoformat(v)
        except ValueError:
            raise ValueError("Date must be in ISO format: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS")
        return v


class KPIMetrics(BaseModel):
    mttd_hours: float
    mttd_target_hours: float
    mttd_status: str
    mttr_hours: float
    mttr_target_hours: float
    mttr_status: str
    false_positive_rate: float
    fp_target_pct: float
    fp_status: str
    true_positive_rate: float
    closure_rate: float
    closure_target_pct: float
    closure_status: str
    detection_rate: float
    detection_target_pct: float


class IncidentCounts(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    false_positives: int
    true_positives: int
    open: int
    in_progress: int
    resolved: int


class ScoresSummary(BaseModel):
    security_posture_score: int
    soc_maturity_level: str
    soc_maturity_score: int
    incident_response_effectiveness: int


class DashboardSummaryResponse(BaseModel):
    date_range: Dict[str, Any]
    incident_counts: IncidentCounts
    kpi_metrics: KPIMetrics
    scores: ScoresSummary
    trends: Dict[str, Any]


class SeverityDistributionItem(BaseModel):
    count: int
    percentage: float


class SeverityDistributionResponse(BaseModel):
    total: int
    distribution: Dict[str, SeverityDistributionItem]
    chart_data: Dict[str, Any]


class MonthlyTrendDataPoint(BaseModel):
    month: str
    total: int
    critical: int
    high: int
    medium: int
    low: int
    info: int


class MonthlyTrendResponse(BaseModel):
    months: int
    data: List[MonthlyTrendDataPoint]
    chart_data: Dict[str, Any]


class AttackCategoryItem(BaseModel):
    category: str
    count: int
    percentage: float
    critical: int
    high: int
    medium: int


class AttackCategoriesResponse(BaseModel):
    total_incidents: int
    top_n: int
    categories: List[AttackCategoryItem]
    chart_data: Dict[str, Any]


class AnalystWorkloadItem(BaseModel):
    analyst: str
    total_assigned: int
    resolved: int
    critical: int
    high: int
    false_positives: int
    resolution_rate: float
    fp_rate: float
    efficiency_score: int


class AnalystWorkloadResponse(BaseModel):
    total_analysts: int
    analysts: List[AnalystWorkloadItem]
    chart_data: Dict[str, Any]


class HeatmapResponse(BaseModel):
    months: int
    days: List[str]
    hours: List[int]
    matrix: List[List[int]]
    peak_day: str
    peak_hour: int
    total_incidents: int


class MitreTacticItem(BaseModel):
    tactic: str
    incident_count: int
    techniques: List[Optional[str]]


class MitreTechniqueItem(BaseModel):
    tactic: str
    technique: Optional[str]
    technique_id: Optional[str]
    count: int


class MitreCoverageResponse(BaseModel):
    total_techniques_detected: int
    tactics_covered: List[str]
    tactic_summary: List[MitreTacticItem]
    top_techniques: List[MitreTechniqueItem]


class PerformanceScoresResponse(BaseModel):
    security_posture_score: int
    soc_maturity_score: int
    ir_effectiveness_score: int
    detection_efficiency_score: int
    response_efficiency_score: int
    maturity_level: str
    grade: str
    score_breakdown: Dict[str, float]
    targets: Dict[str, float]
    target_gaps: Dict[str, float]


class SOCMetricsRequest(BaseModel):
    period_type: str = Field(default="monthly")
    date_from: Optional[str] = None
    date_to: Optional[str] = None

    @field_validator("period_type")
    @classmethod
    def validate_period_type(cls, v):
        allowed = ["daily", "weekly", "monthly", "quarterly", "halfyearly", "yearly", "custom"]
        if v not in allowed:
            raise ValueError(f"period_type must be one of: {allowed}")
        return v


class TrendForecastRequest(BaseModel):
    metric: str = Field(default="total_incidents")
    forecast_months: int = Field(default=3, ge=1, le=12)
    historical_months: int = Field(default=6, ge=3, le=24)

    @field_validator("metric")
    @classmethod
    def validate_metric(cls, v):
        allowed = [
            "total_incidents", "critical_incidents", "high_incidents",
            "mttd_hours", "mttr_hours", "false_positive_rate",
            "closure_rate", "security_posture_score",
        ]
        if v not in allowed:
            raise ValueError(f"metric must be one of: {allowed}")
        return v


class TrendForecastResponse(BaseModel):
    metric: str
    historical_data: List[Dict[str, Any]]
    forecast_data: List[Dict[str, Any]]
    trend_direction: str
    confidence_level: float
    forecast_months: int


class SourceToolsResponse(BaseModel):
    total: int
    sources: List[Dict[str, Any]]


class ComplianceGapAnalysis(BaseModel):
    framework: str
    total_controls: int
    covered_controls: int
    gap_controls: int
    coverage_percentage: float
    high_risk_gaps: List[str]
    recommendations: List[str]


class ComplianceMappingResponse(BaseModel):
    date_range: Dict[str, str]
    frameworks: List[ComplianceGapAnalysis]