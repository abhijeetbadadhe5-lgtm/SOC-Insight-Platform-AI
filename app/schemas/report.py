from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime


class ReportGenerateRequest(BaseModel):
    report_type: str = Field(..., description="Type of report to generate")
    report_format: str = Field(default="pdf", description="Output format: pdf, docx, or excel")
    period_type: Optional[str] = Field(default=None, description="Period type: quarterly or halfyearly")
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    title: Optional[str] = Field(default=None, max_length=512)
    description: Optional[str] = None
    include_charts: bool = True
    include_executive_summary: bool = True
    include_mitre_mapping: bool = True
    include_compliance: bool = True
    include_recommendations: bool = True
    compliance_frameworks: Optional[List[str]] = None
    custom_filters: Optional[Dict[str, Any]] = None

    @field_validator("report_type")
    @classmethod
    def validate_report_type(cls, v):
        allowed = [
            "quarterly_ir", "halfyearly_soc", "executive_security",
            "risk_assessment", "management_dashboard",
        ]
        if v not in allowed:
            raise ValueError(f"report_type must be one of: {allowed}")
        return v

    @field_validator("report_format")
    @classmethod
    def validate_report_format(cls, v):
        allowed = ["pdf", "docx", "excel"]
        if v.lower() not in allowed:
            raise ValueError(f"report_format must be one of: {allowed}")
        return v.lower()

    @field_validator("period_type")
    @classmethod
    def validate_period_type(cls, v):
        if v is None:
            return v
        allowed = ["quarterly", "halfyearly", "monthly", "yearly", "custom"]
        if v not in allowed:
            raise ValueError(f"period_type must be one of: {allowed}")
        return v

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


class ReportResponse(BaseModel):
    id: int
    report_id: str
    generated_by: Optional[int]
    title: str
    report_type: str
    report_format: str
    description: Optional[str]
    period_type: Optional[str]
    period_start: Optional[datetime]
    period_end: Optional[datetime]
    status: str
    error_message: Optional[str]
    file_name: Optional[str]
    file_size: Optional[int]
    total_incidents: Optional[int]
    critical_incidents: Optional[int]
    high_incidents: Optional[int]
    medium_incidents: Optional[int]
    low_incidents: Optional[int]
    mttd_hours: Optional[float]
    mttr_hours: Optional[float]
    false_positive_rate: Optional[float]
    closure_rate: Optional[float]
    detection_rate: Optional[float]
    security_posture_score: Optional[int]
    soc_maturity_score: Optional[int]
    soc_maturity_level: Optional[str]
    ir_effectiveness_score: Optional[int]
    risk_score: Optional[float]
    ai_executive_summary: Optional[str]
    ai_recommendations: Optional[str]
    generation_duration_seconds: Optional[float]
    include_charts: bool
    include_executive_summary: bool
    include_mitre_mapping: bool
    include_compliance: bool
    include_recommendations: bool
    scheduled: bool
    download_count: int
    last_downloaded_at: Optional[datetime]
    created_at: Optional[datetime]
    completed_at: Optional[datetime]
    expires_at: Optional[datetime]

    class Config:
        from_attributes = True


class ReportSummary(BaseModel):
    id: int
    report_id: str
    title: str
    report_type: str
    report_format: str
    period_type: Optional[str]
    period_start: Optional[datetime]
    period_end: Optional[datetime]
    status: str
    security_posture_score: Optional[int]
    soc_maturity_level: Optional[str]
    file_size: Optional[int]
    download_count: int
    scheduled: bool
    created_at: Optional[datetime]
    completed_at: Optional[datetime]

    class Config:
        from_attributes = True


class ReportListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    reports: List[ReportSummary]


class ReportDownloadResponse(BaseModel):
    report_id: str
    file_name: str
    file_path: str
    report_format: str
    file_size: int
    content_type: str


class ScheduleCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=256)
    description: Optional[str] = None
    report_type: str
    report_format: str = Field(default="pdf")
    period_type: str
    frequency: str
    day_of_week: Optional[int] = Field(default=None, ge=0, le=6)
    day_of_month: Optional[int] = Field(default=None, ge=1, le=31)
    hour: int = Field(default=8, ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)
    email_recipients: Optional[str] = None
    include_charts: bool = True
    include_executive_summary: bool = True
    include_mitre_mapping: bool = True
    include_compliance: bool = True
    include_recommendations: bool = True

    @field_validator("report_type")
    @classmethod
    def validate_report_type(cls, v):
        allowed = [
            "quarterly_ir", "halfyearly_soc", "executive_security",
            "risk_assessment", "management_dashboard",
        ]
        if v not in allowed:
            raise ValueError(f"report_type must be one of: {allowed}")
        return v

    @field_validator("report_format")
    @classmethod
    def validate_format(cls, v):
        allowed = ["pdf", "docx", "excel"]
        if v not in allowed:
            raise ValueError(f"report_format must be one of: {allowed}")
        return v

    @field_validator("frequency")
    @classmethod
    def validate_frequency(cls, v):
        allowed = ["daily", "weekly", "monthly", "quarterly", "halfyearly"]
        if v not in allowed:
            raise ValueError(f"frequency must be one of: {allowed}")
        return v


class ScheduleUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=256)
    description: Optional[str] = None
    is_active: Optional[bool] = None
    frequency: Optional[str] = None
    day_of_week: Optional[int] = Field(default=None, ge=0, le=6)
    day_of_month: Optional[int] = Field(default=None, ge=1, le=31)
    hour: Optional[int] = Field(default=None, ge=0, le=23)
    minute: Optional[int] = Field(default=None, ge=0, le=59)
    email_recipients: Optional[str] = None

    @field_validator("frequency")
    @classmethod
    def validate_frequency(cls, v):
        if v is None:
            return v
        allowed = ["daily", "weekly", "monthly", "quarterly", "halfyearly"]
        if v not in allowed:
            raise ValueError(f"frequency must be one of: {allowed}")
        return v


class ScheduleResponse(BaseModel):
    id: int
    schedule_id: str
    name: str
    description: Optional[str]
    report_type: str
    report_format: str
    period_type: str
    frequency: str
    day_of_week: Optional[int]
    day_of_month: Optional[int]
    hour: int
    minute: int
    is_active: bool
    email_recipients: Optional[str]
    include_charts: bool
    include_executive_summary: bool
    include_mitre_mapping: bool
    include_compliance: bool
    include_recommendations: bool
    last_run_at: Optional[datetime]
    last_run_status: Optional[str]
    next_run_at: Optional[datetime]
    total_runs: int
    successful_runs: int
    failed_runs: int
    created_at: Optional[datetime]

    class Config:
        from_attributes = True


class ScheduleListResponse(BaseModel):
    total: int
    schedules: List[ScheduleResponse]