from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime


class NLQueryRequest(BaseModel):
    query: str = Field(..., min_length=3, max_length=1024)
    context: Optional[Dict[str, Any]] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    include_chart_data: bool = False
    max_results: int = Field(default=20, ge=1, le=100)

    @field_validator("date_from", "date_to")
    @classmethod
    def validate_date(cls, v):
        if v is None:
            return v
        try:
            datetime.fromisoformat(v)
        except ValueError:
            raise ValueError("Date must be ISO format: YYYY-MM-DD")
        return v


class NLQueryResponse(BaseModel):
    query: str
    intent: str
    answer: str
    data: Optional[Dict[str, Any]] = None
    chart_data: Optional[Dict[str, Any]] = None
    suggestions: Optional[List[str]] = None
    processing_time_ms: Optional[float] = None
    model_used: Optional[str] = None


class ExecutiveSummaryRequest(BaseModel):
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    period_label: Optional[str] = None
    audience: str = Field(default="executive")
    max_words: int = Field(default=500, ge=100, le=2000)
    include_metrics: bool = True
    include_threats: bool = True
    include_recommendations: bool = True
    tone: str = Field(default="formal")

    @field_validator("audience")
    @classmethod
    def validate_audience(cls, v):
        allowed = ["executive", "technical", "board", "management"]
        if v not in allowed:
            raise ValueError(f"audience must be one of: {allowed}")
        return v

    @field_validator("tone")
    @classmethod
    def validate_tone(cls, v):
        allowed = ["formal", "concise", "detailed", "urgent"]
        if v not in allowed:
            raise ValueError(f"tone must be one of: {allowed}")
        return v


class ExecutiveSummaryResponse(BaseModel):
    summary: str
    key_metrics: Dict[str, Any]
    top_threats: List[str]
    critical_findings: List[str]
    recommendations: List[str]
    risk_level: str
    period: Optional[str]
    generated_at: datetime
    model_used: str
    word_count: int


class ThreatIntelRequest(BaseModel):
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    focus_areas: Optional[List[str]] = None
    include_mitre: bool = True
    include_iocs: bool = True


class ThreatIntelResponse(BaseModel):
    threat_landscape: str
    top_threat_actors: List[str]
    emerging_threats: List[str]
    mitre_tactic_insights: List[Dict[str, str]]
    ioc_summary: Optional[str]
    threat_severity_outlook: str
    recommended_hunts: List[str]
    generated_at: datetime
    model_used: str


class RemediationRequest(BaseModel):
    incident_ids: Optional[List[str]] = None
    attack_categories: Optional[List[str]] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    focus: str = Field(default="all")
    priority: str = Field(default="high")
    include_quick_wins: bool = True
    include_long_term: bool = True

    @field_validator("focus")
    @classmethod
    def validate_focus(cls, v):
        allowed = ["all", "detection", "response", "prevention", "monitoring"]
        if v not in allowed:
            raise ValueError(f"focus must be one of: {allowed}")
        return v

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, v):
        allowed = ["critical", "high", "medium", "all"]
        if v not in allowed:
            raise ValueError(f"priority must be one of: {allowed}")
        return v


class RemediationRecommendation(BaseModel):
    id: int
    category: str
    priority: str
    title: str
    description: str
    implementation_effort: str
    expected_impact: str
    timeline: str
    resources_required: Optional[List[str]]
    compliance_alignment: Optional[List[str]]
    mitre_techniques_addressed: Optional[List[str]]


class RemediationResponse(BaseModel):
    total_recommendations: int
    quick_wins: List[RemediationRecommendation]
    long_term_improvements: List[RemediationRecommendation]
    critical_actions: List[RemediationRecommendation]
    implementation_roadmap: str
    expected_posture_improvement: Optional[int]
    generated_at: datetime
    model_used: str


class MaturityAssessmentRequest(BaseModel):
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    include_roadmap: bool = True
    include_benchmarks: bool = True
    target_level: Optional[str] = None

    @field_validator("target_level")
    @classmethod
    def validate_target_level(cls, v):
        if v is None:
            return v
        allowed = ["initial", "developing", "defined", "managed", "optimizing"]
        if v not in allowed:
            raise ValueError(f"target_level must be one of: {allowed}")
        return v


class MaturityDimension(BaseModel):
    dimension: str
    current_score: int
    max_score: int
    maturity_level: str
    strengths: List[str]
    gaps: List[str]
    improvement_actions: List[str]


class MaturityAssessmentResponse(BaseModel):
    overall_maturity_score: int
    overall_maturity_level: str
    dimensions: List[MaturityDimension]
    assessment_narrative: str
    benchmark_comparison: Optional[str]
    improvement_roadmap: Optional[str]
    target_level: Optional[str]
    estimated_time_to_target: Optional[str]
    generated_at: datetime
    model_used: str


class RiskScoreRequest(BaseModel):
    incident_id: Optional[str] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    include_trend: bool = True


class RiskScoreResponse(BaseModel):
    overall_risk_score: float
    risk_level: str
    risk_components: Dict[str, float]
    top_risk_factors: List[str]
    risk_trend: Optional[str]
    risk_narrative: str
    mitigation_priority: List[str]
    generated_at: datetime
    model_used: str


class IncidentNarrativeRequest(BaseModel):
    incident_id: str
    include_timeline: bool = True
    include_root_cause: bool = True
    include_lessons_learned: bool = True
    audience: str = Field(default="technical")

    @field_validator("audience")
    @classmethod
    def validate_audience(cls, v):
        allowed = ["technical", "management", "executive"]
        if v not in allowed:
            raise ValueError(f"audience must be one of: {allowed}")
        return v


class IncidentNarrativeResponse(BaseModel):
    incident_id: str
    narrative: str
    timeline_summary: Optional[str]
    root_cause_analysis: Optional[str]
    impact_assessment: str
    lessons_learned: Optional[str]
    prevention_steps: List[str]
    generated_at: datetime
    model_used: str


class ComplianceMappingRequest(BaseModel):
    frameworks: List[str] = Field(default=["NIST CSF", "ISO 27001", "CIS Controls"])
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    include_gap_analysis: bool = True
    include_remediation: bool = True

    @field_validator("frameworks")
    @classmethod
    def validate_frameworks(cls, v):
        allowed = ["NIST CSF", "ISO 27001", "CIS Controls", "SOC 2", "PCI DSS", "HIPAA", "GDPR"]
        for framework in v:
            if framework not in allowed:
                raise ValueError(f"Framework '{framework}' not supported. Allowed: {allowed}")
        return v


class ComplianceMappingResponse(BaseModel):
    frameworks_analyzed: List[str]
    mappings: List[Dict[str, Any]]
    overall_compliance_score: float
    critical_gaps: List[str]
    compliance_narrative: str
    remediation_priorities: List[str]
    generated_at: datetime
    model_used: str