from sqlalchemy import Column, Integer, String, DateTime, Float, ForeignKey, UniqueConstraint, Index, Boolean, Text
from sqlalchemy.sql import func
from app.database.base import Base


class SOCMetricsSnapshot(Base):
    __tablename__ = "soc_metrics_snapshots"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    snapshot_id = Column(String(128), unique=True, index=True, nullable=False)
    generated_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    period_type = Column(String(32), nullable=False, index=True)
    period_start = Column(DateTime(timezone=True), nullable=False, index=True)
    period_end = Column(DateTime(timezone=True), nullable=False, index=True)

    total_incidents = Column(Integer, default=0, nullable=False)
    critical_incidents = Column(Integer, default=0, nullable=False)
    high_incidents = Column(Integer, default=0, nullable=False)
    medium_incidents = Column(Integer, default=0, nullable=False)
    low_incidents = Column(Integer, default=0, nullable=False)
    info_incidents = Column(Integer, default=0, nullable=False)

    total_alerts = Column(Integer, default=0, nullable=False)
    total_true_positives = Column(Integer, default=0, nullable=False)
    total_false_positives = Column(Integer, default=0, nullable=False)
    total_escalations = Column(Integer, default=0, nullable=False)
    total_data_breaches = Column(Integer, default=0, nullable=False)

    open_incidents = Column(Integer, default=0, nullable=False)
    in_progress_incidents = Column(Integer, default=0, nullable=False)
    resolved_incidents = Column(Integer, default=0, nullable=False)
    closed_incidents = Column(Integer, default=0, nullable=False)

    avg_mttd_hours = Column(Float, nullable=True)
    min_mttd_hours = Column(Float, nullable=True)
    max_mttd_hours = Column(Float, nullable=True)
    p95_mttd_hours = Column(Float, nullable=True)

    avg_mttr_hours = Column(Float, nullable=True)
    min_mttr_hours = Column(Float, nullable=True)
    max_mttr_hours = Column(Float, nullable=True)
    p95_mttr_hours = Column(Float, nullable=True)

    avg_time_to_contain_hours = Column(Float, nullable=True)

    false_positive_rate = Column(Float, nullable=True)
    true_positive_rate = Column(Float, nullable=True)
    detection_rate = Column(Float, nullable=True)
    closure_rate = Column(Float, nullable=True)
    escalation_rate = Column(Float, nullable=True)
    sla_compliance_rate = Column(Float, nullable=True)

    security_posture_score = Column(Integer, nullable=True)
    soc_maturity_score = Column(Integer, nullable=True)
    soc_maturity_level = Column(String(32), nullable=True)
    ir_effectiveness_score = Column(Integer, nullable=True)
    detection_efficiency_score = Column(Integer, nullable=True)
    response_efficiency_score = Column(Integer, nullable=True)
    risk_score = Column(Float, nullable=True)

    top_attack_categories = Column(String(1024), nullable=True)
    top_mitre_tactics = Column(String(1024), nullable=True)
    top_source_ips = Column(String(1024), nullable=True)
    top_affected_hosts = Column(String(1024), nullable=True)
    unique_attack_categories = Column(Integer, default=0, nullable=False)
    unique_mitre_techniques = Column(Integer, default=0, nullable=False)

    total_analysts_active = Column(Integer, default=0, nullable=False)
    avg_incidents_per_analyst = Column(Float, nullable=True)

    previous_period_total = Column(Integer, nullable=True)
    total_incidents_change_pct = Column(Float, nullable=True)
    previous_posture_score = Column(Integer, nullable=True)
    posture_score_change = Column(Float, nullable=True)

    notes = Column(Text, nullable=True)
    is_baseline = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("period_type", "period_start", name="uq_metrics_period"),
        Index("ix_metrics_period_type", "period_type", "period_start"),
        Index("ix_metrics_posture_score", "security_posture_score"),
    )

    def __repr__(self):
        return f"<SOCMetricsSnapshot period={self.period_type} start={self.period_start} score={self.security_posture_score}>"