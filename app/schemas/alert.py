from pydantic import BaseModel, Field, field_validator
from typing import Optional, List
from datetime import datetime


class AlertCreate(BaseModel):
    alert_id: Optional[str] = None
    incident_id: Optional[str] = None
    title: str = Field(..., min_length=1, max_length=512)
    description: Optional[str] = None
    severity: str = Field(default="medium")
    alert_type: Optional[str] = Field(default=None, max_length=128)
    status: str = Field(default="new")
    source_tool: Optional[str] = Field(default=None, max_length=128)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    affected_host: Optional[str] = Field(default=None, max_length=256)
    affected_user: Optional[str] = Field(default=None, max_length=256)
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    rule_id: Optional[str] = Field(default=None, max_length=128)
    rule_name: Optional[str] = Field(default=None, max_length=256)
    rule_category: Optional[str] = Field(default=None, max_length=128)
    signature_id: Optional[str] = Field(default=None, max_length=128)
    mitre_tactic: Optional[str] = Field(default=None, max_length=128)
    mitre_technique: Optional[str] = Field(default=None, max_length=256)
    mitre_technique_id: Optional[str] = Field(default=None, max_length=16)
    confidence_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    risk_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    ioc_indicators: Optional[str] = None
    tags: Optional[str] = Field(default=None, max_length=512)

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        allowed = ["critical", "high", "medium", "low", "info"]
        if v.lower() not in allowed:
            raise ValueError(f"Severity must be one of: {allowed}")
        return v.lower()

    @field_validator("status")
    @classmethod
    def validate_status(cls, v):
        allowed = ["new", "acknowledged", "in_progress", "resolved", "suppressed", "false_positive"]
        if v.lower() not in allowed:
            raise ValueError(f"Status must be one of: {allowed}")
        return v.lower()


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    incident_id: Optional[str] = None
    false_positive: Optional[bool] = None
    suppressed: Optional[bool] = None
    escalated: Optional[bool] = None
    correlated: Optional[bool] = None
    acknowledged_by: Optional[str] = None
    tags: Optional[str] = None

    @field_validator("status")
    @classmethod
    def validate_status(cls, v):
        if v is None:
            return v
        allowed = ["new", "acknowledged", "in_progress", "resolved", "suppressed", "false_positive"]
        if v not in allowed:
            raise ValueError(f"Status must be one of: {allowed}")
        return v


class AlertResponse(BaseModel):
    id: int
    alert_id: str
    incident_id: Optional[str]
    upload_id: Optional[str]
    title: str
    description: Optional[str]
    severity: str
    alert_type: Optional[str]
    status: str
    source_tool: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    affected_host: Optional[str]
    affected_user: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    rule_id: Optional[str]
    rule_name: Optional[str]
    rule_category: Optional[str]
    signature_id: Optional[str]
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    mitre_technique_id: Optional[str]
    confidence_score: Optional[float]
    risk_score: Optional[float]
    alert_count: int
    false_positive: bool
    suppressed: bool
    escalated: bool
    correlated: bool
    first_seen_at: Optional[datetime]
    last_seen_at: Optional[datetime]
    acknowledged_at: Optional[datetime]
    acknowledged_by: Optional[str]
    ioc_indicators: Optional[str]
    tags: Optional[str]
    created_at: Optional[datetime]

    class Config:
        from_attributes = True


class AlertSummary(BaseModel):
    id: int
    alert_id: str
    title: str
    severity: str
    status: str
    alert_type: Optional[str]
    source_tool: Optional[str]
    source_ip: Optional[str]
    affected_host: Optional[str]
    mitre_technique_id: Optional[str]
    false_positive: bool
    alert_count: int
    first_seen_at: Optional[datetime]
    last_seen_at: Optional[datetime]

    class Config:
        from_attributes = True


class AlertListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    alerts: List[AlertSummary]


class AlertCorrelationRequest(BaseModel):
    alert_ids: List[str] = Field(..., min_length=2, max_length=50)
    incident_id: Optional[str] = None
    create_new_incident: bool = False
    incident_title: Optional[str] = None
    incident_severity: Optional[str] = None