from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, Float, ForeignKey, Index
from sqlalchemy.sql import func
from app.database.base import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    alert_id = Column(String(128), unique=True, index=True, nullable=False)
    incident_id = Column(String(128), ForeignKey("incidents.incident_id", ondelete="SET NULL"), nullable=True, index=True)
    upload_id = Column(String(128), ForeignKey("file_uploads.upload_id", ondelete="SET NULL"), nullable=True, index=True)

    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(16), nullable=False, index=True)
    alert_type = Column(String(128), nullable=True, index=True)
    status = Column(String(32), default="new", nullable=False, index=True)

    source_tool = Column(String(128), nullable=True, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True)
    affected_host = Column(String(256), nullable=True)
    affected_user = Column(String(256), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)

    rule_id = Column(String(128), nullable=True)
    rule_name = Column(String(256), nullable=True)
    rule_category = Column(String(128), nullable=True)
    signature_id = Column(String(128), nullable=True)

    mitre_tactic = Column(String(128), nullable=True)
    mitre_technique = Column(String(256), nullable=True)
    mitre_technique_id = Column(String(16), nullable=True)

    confidence_score = Column(Float, nullable=True)
    risk_score = Column(Float, nullable=True)
    alert_count = Column(Integer, default=1, nullable=False)

    false_positive = Column(Boolean, default=False, nullable=False, index=True)
    suppressed = Column(Boolean, default=False, nullable=False)
    escalated = Column(Boolean, default=False, nullable=False)
    correlated = Column(Boolean, default=False, nullable=False)

    raw_log = Column(Text, nullable=True)
    ioc_indicators = Column(Text, nullable=True)
    tags = Column(String(512), nullable=True)

    first_seen_at = Column(DateTime(timezone=True), nullable=True, index=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    acknowledged_by = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_alerts_severity_status", "severity", "status"),
        Index("ix_alerts_source_tool_type", "source_tool", "alert_type"),
        Index("ix_alerts_first_seen_severity", "first_seen_at", "severity"),
    )

    def __repr__(self):
        return f"<Alert id={self.id} alert_id={self.alert_id} severity={self.severity}>"