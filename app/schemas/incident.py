from pydantic import BaseModel, Field, field_validator, model_validator
from typing import Optional, List, Dict, Any
from datetime import datetime


class IncidentCreate(BaseModel):
    incident_id: Optional[str] = None
    title: str = Field(..., min_length=1, max_length=512)
    description: Optional[str] = None
    severity: str = Field(default="medium")
    status: str = Field(default="open")
    priority: Optional[int] = Field(default=2, ge=1, le=5)
    attack_category: Optional[str] = Field(default=None, max_length=128)
    attack_subcategory: Optional[str] = Field(default=None, max_length=128)
    attack_vector: Optional[str] = Field(default=None, max_length=64)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = Field(default=None, max_length=16)
    affected_host: Optional[str] = Field(default=None, max_length=256)
    affected_user: Optional[str] = Field(default=None, max_length=256)
    affected_asset: Optional[str] = Field(default=None, max_length=256)
    network_segment: Optional[str] = Field(default=None, max_length=128)
    geo_country: Optional[str] = Field(default=None, max_length=64)
    geo_city: Optional[str] = Field(default=None, max_length=64)
    source_tool: Optional[str] = Field(default=None, max_length=128)
    rule_id: Optional[str] = Field(default=None, max_length=128)
    rule_name: Optional[str] = Field(default=None, max_length=256)
    mitre_tactic: Optional[str] = Field(default=None, max_length=128)
    mitre_tactic_id: Optional[str] = Field(default=None, max_length=16)
    mitre_technique: Optional[str] = Field(default=None, max_length=256)
    mitre_technique_id: Optional[str] = Field(default=None, max_length=16)
    mitre_subtechnique: Optional[str] = Field(default=None, max_length=256)
    mitre_subtechnique_id: Optional[str] = Field(default=None, max_length=16)
    detected_at: Optional[datetime] = None
    responded_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    assigned_analyst: Optional[str] = Field(default=None, max_length=128)
    assigned_team: Optional[str] = Field(default=None, max_length=128)
    false_positive: bool = False
    escalated: bool = False
    requires_patching: bool = False
    data_breach: bool = False
    risk_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    confidence_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    compliance_frameworks: Optional[str] = None
    cve_ids: Optional[str] = None
    remediation_steps: Optional[str] = None
    analyst_notes: Optional[str] = None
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
        allowed = ["open", "in_progress", "resolved", "closed", "false_positive"]
        if v.lower() not in allowed:
            raise ValueError(f"Status must be one of: {allowed}")
        return v.lower()


class IncidentUpdate(BaseModel):
    title: Optional[str] = Field(default=None, max_length=512)
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[int] = Field(default=None, ge=1, le=5)
    attack_category: Optional[str] = None
    attack_vector: Optional[str] = None
    affected_host: Optional[str] = None
    affected_user: Optional[str] = None
    assigned_analyst: Optional[str] = None
    assigned_team: Optional[str] = None
    escalated_to: Optional[str] = None
    false_positive: Optional[bool] = None
    escalated: Optional[bool] = None
    requires_patching: Optional[bool] = None
    data_breach: Optional[bool] = None
    risk_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    responded_at: Optional[datetime] = None
    contained_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    remediation_steps: Optional[str] = None
    root_cause: Optional[str] = None
    lessons_learned: Optional[str] = None
    analyst_notes: Optional[str] = None
    closure_notes: Optional[str] = None
    compliance_frameworks: Optional[str] = None
    cve_ids: Optional[str] = None
    tags: Optional[str] = None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        if v is None:
            return v
        allowed = ["critical", "high", "medium", "low", "info"]
        if v.lower() not in allowed:
            raise ValueError(f"Severity must be one of: {allowed}")
        return v.lower()

    @field_validator("status")
    @classmethod
    def validate_status(cls, v):
        if v is None:
            return v
        allowed = ["open", "in_progress", "resolved", "closed", "false_positive"]
        if v.lower() not in allowed:
            raise ValueError(f"Status must be one of: {allowed}")
        return v.lower()


class IncidentResponse(BaseModel):
    id: int
    incident_id: str
    upload_id: Optional[str]
    uploaded_by: Optional[int]
    title: str
    description: Optional[str]
    severity: str
    status: str
    priority: Optional[int]
    attack_category: Optional[str]
    attack_subcategory: Optional[str]
    attack_vector: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: Optional[str]
    affected_host: Optional[str]
    affected_user: Optional[str]
    affected_asset: Optional[str]
    network_segment: Optional[str]
    geo_country: Optional[str]
    geo_city: Optional[str]
    source_tool: Optional[str]
    rule_id: Optional[str]
    rule_name: Optional[str]
    mitre_tactic: Optional[str]
    mitre_tactic_id: Optional[str]
    mitre_technique: Optional[str]
    mitre_technique_id: Optional[str]
    mitre_subtechnique: Optional[str]
    mitre_subtechnique_id: Optional[str]
    detected_at: Optional[datetime]
    reported_at: Optional[datetime]
    responded_at: Optional[datetime]
    contained_at: Optional[datetime]
    resolved_at: Optional[datetime]
    closed_at: Optional[datetime]
    mttd_hours: Optional[float]
    mttr_hours: Optional[float]
    time_to_contain_hours: Optional[float]
    assigned_analyst: Optional[str]
    assigned_team: Optional[str]
    escalated_to: Optional[str]
    reviewed_by: Optional[str]
    false_positive: bool
    true_positive: bool
    escalated: bool
    requires_patching: bool
    data_breach: bool
    risk_score: Optional[float]
    confidence_score: Optional[float]
    impact_score: Optional[float]
    compliance_frameworks: Optional[str]
    cve_ids: Optional[str]
    ioc_hashes: Optional[str]
    ioc_domains: Optional[str]
    ioc_ips: Optional[str]
    remediation_steps: Optional[str]
    root_cause: Optional[str]
    lessons_learned: Optional[str]
    analyst_notes: Optional[str]
    closure_notes: Optional[str]
    tags: Optional[str]
    created_at: Optional[datetime]
    updated_at: Optional[datetime]

    class Config:
        from_attributes = True


class IncidentSummary(BaseModel):
    id: int
    incident_id: str
    title: str
    severity: str
    status: str
    attack_category: Optional[str]
    affected_host: Optional[str]
    assigned_analyst: Optional[str]
    mitre_tactic: Optional[str]
    mitre_technique_id: Optional[str]
    false_positive: bool
    risk_score: Optional[float]
    detected_at: Optional[datetime]
    resolved_at: Optional[datetime]
    mttd_hours: Optional[float]
    mttr_hours: Optional[float]

    class Config:
        from_attributes = True


class IncidentFilter(BaseModel):
    severity: Optional[List[str]] = None
    status: Optional[List[str]] = None
    attack_category: Optional[List[str]] = None
    assigned_analyst: Optional[str] = None
    false_positive: Optional[bool] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    source_tool: Optional[str] = None
    upload_id: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    search: Optional[str] = None
    skip: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=500)
    sort_by: str = Field(default="detected_at")
    sort_order: str = Field(default="desc")

    @field_validator("sort_order")
    @classmethod
    def validate_sort_order(cls, v):
        if v not in ["asc", "desc"]:
            raise ValueError("sort_order must be 'asc' or 'desc'")
        return v


class IncidentBulkUpdate(BaseModel):
    incident_ids: List[str] = Field(..., min_length=1, max_length=100)
    status: Optional[str] = None
    assigned_analyst: Optional[str] = None
    false_positive: Optional[bool] = None
    tags: Optional[str] = None

    @field_validator("status")
    @classmethod
    def validate_status(cls, v):
        if v is None:
            return v
        allowed = ["open", "in_progress", "resolved", "closed", "false_positive"]
        if v not in allowed:
            raise ValueError(f"Status must be one of: {allowed}")
        return v


class IncidentListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    incidents: List[IncidentSummary]


class IncidentTimeline(BaseModel):
    incident_id: str
    title: str
    severity: str
    events: List[Dict[str, Any]]