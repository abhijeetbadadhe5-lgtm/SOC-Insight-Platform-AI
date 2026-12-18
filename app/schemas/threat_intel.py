from pydantic import BaseModel, Field, field_validator
from typing import Optional, List
from datetime import datetime


class ThreatIndicatorCreate(BaseModel):
    indicator_type: str = Field(..., description="ip, domain, url, hash_md5, hash_sha256, hash_sha1, email, filename")
    indicator_value: str = Field(..., min_length=1, max_length=512)
    threat_type: Optional[str] = Field(default=None, max_length=128)
    threat_actor: Optional[str] = Field(default=None, max_length=256)
    malware_family: Optional[str] = Field(default=None, max_length=256)
    campaign: Optional[str] = Field(default=None, max_length=256)
    confidence: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    severity: Optional[str] = None
    tlp: str = Field(default="WHITE")
    source: Optional[str] = Field(default=None, max_length=128)
    source_reference: Optional[str] = Field(default=None, max_length=512)
    description: Optional[str] = None
    tags: Optional[str] = Field(default=None, max_length=512)
    mitre_techniques: Optional[str] = None
    cve_ids: Optional[str] = None
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None

    @field_validator("indicator_type")
    @classmethod
    def validate_type(cls, v):
        allowed = ["ip", "domain", "url", "hash_md5", "hash_sha256", "hash_sha1", "email", "filename", "registry_key", "mutex"]
        if v.lower() not in allowed:
            raise ValueError(f"indicator_type must be one of: {allowed}")
        return v.lower()

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        if v is None:
            return v
        allowed = ["critical", "high", "medium", "low", "info"]
        if v.lower() not in allowed:
            raise ValueError(f"severity must be one of: {allowed}")
        return v.lower()

    @field_validator("tlp")
    @classmethod
    def validate_tlp(cls, v):
        allowed = ["WHITE", "GREEN", "AMBER", "RED"]
        if v.upper() not in allowed:
            raise ValueError(f"tlp must be one of: {allowed}")
        return v.upper()


class ThreatIndicatorUpdate(BaseModel):
    threat_type: Optional[str] = None
    threat_actor: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    severity: Optional[str] = None
    tlp: Optional[str] = None
    is_active: Optional[bool] = None
    is_whitelisted: Optional[bool] = None
    description: Optional[str] = None
    tags: Optional[str] = None
    valid_until: Optional[datetime] = None


class ThreatIndicatorResponse(BaseModel):
    id: int
    indicator_id: str
    indicator_type: str
    indicator_value: str
    threat_type: Optional[str]
    threat_actor: Optional[str]
    malware_family: Optional[str]
    campaign: Optional[str]
    confidence: Optional[float]
    severity: Optional[str]
    tlp: str
    source: Optional[str]
    source_reference: Optional[str]
    description: Optional[str]
    tags: Optional[str]
    mitre_techniques: Optional[str]
    cve_ids: Optional[str]
    is_active: bool
    is_whitelisted: bool
    hit_count: int
    last_seen_at: Optional[datetime]
    first_seen_at: Optional[datetime]
    valid_from: Optional[datetime]
    valid_until: Optional[datetime]
    created_at: Optional[datetime]

    class Config:
        from_attributes = True


class ThreatIndicatorListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    indicators: List[ThreatIndicatorResponse]


class IOCLookupRequest(BaseModel):
    indicators: List[str] = Field(..., min_length=1, max_length=100)
    indicator_type: Optional[str] = None


class IOCLookupResponse(BaseModel):
    total_queried: int
    total_matched: int
    matches: List[ThreatIndicatorResponse]
    unmatched: List[str]


class ThreatCampaignCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=256)
    description: Optional[str] = None
    threat_actor: Optional[str] = Field(default=None, max_length=256)
    threat_actor_aliases: Optional[str] = None
    origin_country: Optional[str] = Field(default=None, max_length=64)
    motivation: Optional[str] = Field(default=None, max_length=128)
    severity: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    tlp: str = Field(default="WHITE")
    target_sectors: Optional[str] = None
    target_countries: Optional[str] = None
    mitre_tactics: Optional[str] = None
    mitre_techniques: Optional[str] = None
    malware_used: Optional[str] = None
    tools_used: Optional[str] = None
    first_observed_at: Optional[datetime] = None
    last_observed_at: Optional[datetime] = None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        if v is None:
            return v
        allowed = ["critical", "high", "medium", "low"]
        if v.lower() not in allowed:
            raise ValueError(f"severity must be one of: {allowed}")
        return v.lower()


class ThreatCampaignResponse(BaseModel):
    id: int
    campaign_id: str
    name: str
    description: Optional[str]
    threat_actor: Optional[str]
    threat_actor_aliases: Optional[str]
    origin_country: Optional[str]
    motivation: Optional[str]
    severity: Optional[str]
    confidence: Optional[float]
    tlp: str
    target_sectors: Optional[str]
    target_countries: Optional[str]
    mitre_tactics: Optional[str]
    mitre_techniques: Optional[str]
    malware_used: Optional[str]
    tools_used: Optional[str]
    is_active: bool
    total_incidents: int
    first_observed_at: Optional[datetime]
    last_observed_at: Optional[datetime]
    created_at: Optional[datetime]

    class Config:
        from_attributes = True


class ThreatCampaignListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    campaigns: List[ThreatCampaignResponse]