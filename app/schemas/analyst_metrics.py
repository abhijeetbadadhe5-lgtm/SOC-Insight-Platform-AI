from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict
from datetime import datetime


class AnalystMetricsCreate(BaseModel):
    analyst_username: str = Field(..., min_length=1, max_length=128)
    user_id: Optional[int] = None
    period_start: datetime
    period_end: datetime
    period_type: str = Field(default="monthly")
    total_assigned: int = Field(default=0, ge=0)
    total_resolved: int = Field(default=0, ge=0)
    total_closed: int = Field(default=0, ge=0)
    total_in_progress: int = Field(default=0, ge=0)
    total_escalated: int = Field(default=0, ge=0)
    total_false_positives: int = Field(default=0, ge=0)
    total_true_positives: int = Field(default=0, ge=0)
    critical_handled: int = Field(default=0, ge=0)
    high_handled: int = Field(default=0, ge=0)
    medium_handled: int = Field(default=0, ge=0)
    low_handled: int = Field(default=0, ge=0)
    avg_mttd_hours: Optional[float] = Field(default=None, ge=0.0)
    avg_mttr_hours: Optional[float] = Field(default=None, ge=0.0)
    avg_time_to_contain_hours: Optional[float] = Field(default=None, ge=0.0)
    avg_time_to_close_hours: Optional[float] = Field(default=None, ge=0.0)
    notes: Optional[str] = Field(default=None, max_length=1024)

    @field_validator("period_type")
    @classmethod
    def validate_period_type(cls, v):
        allowed = ["daily", "weekly", "monthly", "quarterly", "halfyearly", "yearly"]
        if v not in allowed:
            raise ValueError(f"period_type must be one of: {allowed}")
        return v


class AnalystMetricsResponse(BaseModel):
    id: int
    analyst_username: str
    user_id: Optional[int]
    period_start: datetime
    period_end: datetime
    period_type: str
    total_assigned: int
    total_resolved: int
    total_closed: int
    total_in_progress: int
    total_escalated: int
    total_false_positives: int
    total_true_positives: int
    critical_handled: int
    high_handled: int
    medium_handled: int
    low_handled: int
    avg_mttd_hours: Optional[float]
    avg_mttr_hours: Optional[float]
    avg_time_to_contain_hours: Optional[float]
    avg_time_to_close_hours: Optional[float]
    resolution_rate: Optional[float]
    false_positive_rate: Optional[float]
    escalation_rate: Optional[float]
    sla_compliance_rate: Optional[float]
    efficiency_score: Optional[float]
    performance_score: Optional[float]
    accuracy_score: Optional[float]
    overall_score: Optional[float]
    performance_grade: Optional[str]
    performance_tier: Optional[str]
    top_attack_categories: Optional[str]
    top_mitre_tactics: Optional[str]
    unique_attack_types: int
    notes: Optional[str]
    created_at: Optional[datetime]
    updated_at: Optional[datetime]

    class Config:
        from_attributes = True


class AnalystMetricsSummary(BaseModel):
    analyst_username: str
    period_type: str
    period_start: datetime
    period_end: datetime
    total_assigned: int
    total_resolved: int
    resolution_rate: Optional[float]
    false_positive_rate: Optional[float]
    avg_mttr_hours: Optional[float]
    overall_score: Optional[float]
    performance_grade: Optional[str]
    performance_tier: Optional[str]

    class Config:
        from_attributes = True


class AnalystLeaderboard(BaseModel):
    rank: int
    analyst_username: str
    overall_score: float
    performance_grade: str
    total_assigned: int
    total_resolved: int
    resolution_rate: float
    avg_mttr_hours: Optional[float]
    critical_handled: int
    period_type: str


class AnalystMetricsListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    metrics: List[AnalystMetricsSummary]


class AnalystLeaderboardResponse(BaseModel):
    period_type: str
    period_start: Optional[datetime]
    period_end: Optional[datetime]
    total_analysts: int
    leaderboard: List[AnalystLeaderboard]
    team_averages: Dict[str, Optional[float]]


class AnalystPerformanceTrendResponse(BaseModel):
    analyst_username: str
    periods: List[AnalystMetricsSummary]
    trend_overall_score: str
    trend_resolution_rate: str
    trend_mttr: str
    best_period: Optional[str]
    worst_period: Optional[str]