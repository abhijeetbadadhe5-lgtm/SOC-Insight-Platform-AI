from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, Text, Float,
    ForeignKey, Index, JSON
)
from sqlalchemy.sql import func
from app.database.base import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(String(128), unique=True, index=True, nullable=False)
    upload_id = Column(String(128), ForeignKey("file_uploads.upload_id", ondelete="SET NULL"), nullable=True, index=True)
    uploaded_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(16), default="medium", nullable=False, index=True)
    status = Column(String(32), default="open", nullable=False, index=True)
    priority = Column(Integer, default=2, nullable=False)
    attack_category = Column(String(128), nullable=True, index=True)
    attack_subcategory = Column(String(128), nullable=True)
    attack_vector = Column(String(64), nullable=True)

    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    affected_host = Column(String(256), nullable=True, index=True)
    affected_user = Column(String(256), nullable=True, index=True)
    affected_asset = Column(String(256), nullable=True)
    network_segment = Column(String(128), nullable=True)
    geo_country = Column(String(64), nullable=True)
    geo_city = Column(String(64), nullable=True)

    source_tool = Column(String(128), nullable=True, index=True)
    source_log_id = Column(String(256), nullable=True)
    source_event_id = Column(String(128), nullable=True)
    rule_id = Column(String(128), nullable=True)
    rule_name = Column(String(256), nullable=True)

    mitre_tactic = Column(String(128), nullable=True, index=True)
    mitre_tactic_id = Column(String(16), nullable=True)
    mitre_technique = Column(String(256), nullable=True, index=True)
    mitre_technique_id = Column(String(16), nullable=True, index=True)
    mitre_subtechnique = Column(String(256), nullable=True)
    mitre_subtechnique_id = Column(String(16), nullable=True)

    detected_at = Column(DateTime(timezone=True), nullable=True, index=True)
    reported_at = Column(DateTime(timezone=True), nullable=True)
    responded_at = Column(DateTime(timezone=True), nullable=True)
    contained_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)

    mttd_hours = Column(Float, nullable=True)
    mttr_hours = Column(Float, nullable=True)
    time_to_contain_hours = Column(Float, nullable=True)

    assigned_analyst = Column(String(128), nullable=True, index=True)
    assigned_team = Column(String(128), nullable=True)
    escalated_to = Column(String(128), nullable=True)
    reviewed_by = Column(String(128), nullable=True)

    false_positive = Column(Boolean, default=False, nullable=False, index=True)
    true_positive = Column(Boolean, default=True, nullable=False)
    escalated = Column(Boolean, default=False, nullable=False)
    requires_patching = Column(Boolean, default=False, nullable=False)
    data_breach = Column(Boolean, default=False, nullable=False)

    risk_score = Column(Float, nullable=True)
    confidence_score = Column(Float, nullable=True)
    impact_score = Column(Float, nullable=True)
    exploitability_score = Column(Float, nullable=True)

    compliance_frameworks = Column(String(512), nullable=True)
    cve_ids = Column(String(512), nullable=True)
    ioc_hashes = Column(Text, nullable=True)
    ioc_domains = Column(Text, nullable=True)
    ioc_ips = Column(Text, nullable=True)

    remediation_steps = Column(Text, nullable=True)
    root_cause = Column(Text, nullable=True)
    lessons_learned = Column(Text, nullable=True)
    analyst_notes = Column(Text, nullable=True)
    closure_notes = Column(Text, nullable=True)

    raw_data = Column(Text, nullable=True)
    tags = Column(String(512), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_incidents_detected_severity", "detected_at", "severity"),
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_upload_analyst", "upload_id", "assigned_analyst"),
    )

    def __repr__(self):
        return f"<Incident id={self.id} incident_id={self.incident_id} severity={self.severity} status={self.status}>"