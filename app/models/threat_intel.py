from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, Float, Index
from sqlalchemy.sql import func
from app.database.base import Base


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    indicator_id = Column(String(128), unique=True, index=True, nullable=False)

    indicator_type = Column(String(32), nullable=False, index=True)
    indicator_value = Column(String(512), nullable=False, index=True)

    threat_type = Column(String(128), nullable=True, index=True)
    threat_actor = Column(String(256), nullable=True)
    malware_family = Column(String(256), nullable=True)
    campaign = Column(String(256), nullable=True)

    confidence = Column(Float, nullable=True)
    severity = Column(String(16), nullable=True, index=True)
    tlp = Column(String(16), default="WHITE", nullable=False)

    source = Column(String(128), nullable=True)
    source_reference = Column(String(512), nullable=True)
    description = Column(Text, nullable=True)
    tags = Column(String(512), nullable=True)

    mitre_techniques = Column(String(512), nullable=True)
    cve_ids = Column(String(512), nullable=True)

    is_active = Column(Boolean, default=True, nullable=False, index=True)
    is_whitelisted = Column(Boolean, default=False, nullable=False)
    hit_count = Column(Integer, default=0, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    first_seen_at = Column(DateTime(timezone=True), nullable=True)
    valid_from = Column(DateTime(timezone=True), nullable=True)
    valid_until = Column(DateTime(timezone=True), nullable=True, index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_ioc_type_value", "indicator_type", "indicator_value"),
        Index("ix_ioc_active_type", "is_active", "indicator_type"),
        Index("ix_ioc_severity_active", "severity", "is_active"),
    )

    def __repr__(self):
        return f"<ThreatIndicator type={self.indicator_type} value={self.indicator_value[:32]}>"


class ThreatCampaign(Base):
    __tablename__ = "threat_campaigns"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    campaign_id = Column(String(128), unique=True, index=True, nullable=False)

    name = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)
    threat_actor = Column(String(256), nullable=True, index=True)
    threat_actor_aliases = Column(Text, nullable=True)
    origin_country = Column(String(64), nullable=True)
    motivation = Column(String(128), nullable=True)

    severity = Column(String(16), nullable=True, index=True)
    confidence = Column(Float, nullable=True)
    tlp = Column(String(16), default="WHITE", nullable=False)

    target_sectors = Column(Text, nullable=True)
    target_countries = Column(String(512), nullable=True)
    mitre_tactics = Column(Text, nullable=True)
    mitre_techniques = Column(Text, nullable=True)
    malware_used = Column(Text, nullable=True)
    tools_used = Column(Text, nullable=True)

    is_active = Column(Boolean, default=True, nullable=False, index=True)
    total_incidents = Column(Integer, default=0, nullable=False)
    first_observed_at = Column(DateTime(timezone=True), nullable=True)
    last_observed_at = Column(DateTime(timezone=True), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_campaigns_actor_active", "threat_actor", "is_active"),
        Index("ix_campaigns_severity", "severity", "is_active"),
    )

    def __repr__(self):
        return f"<ThreatCampaign name={self.name} actor={self.threat_actor}>"