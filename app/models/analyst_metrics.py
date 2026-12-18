from sqlalchemy import Column, Integer, String, Boolean, DateTime, Float, ForeignKey, UniqueConstraint, Index
from sqlalchemy.sql import func
from app.database.base import Base


class AnalystMetrics(Base):
    __tablename__ = "analyst_metrics"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    analyst_username = Column(String(128), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    period_start = Column(DateTime(timezone=True), nullable=False)
    period_end = Column(DateTime(timezone=True), nullable=False)
    period_type = Column(String(32), default="monthly", nullable=False)

    total_assigned = Column(Integer, default=0, nullable=False)
    total_resolved = Column(Integer, default=0, nullable=False)
    total_closed = Column(Integer, default=0, nullable=False)
    total_in_progress = Column(Integer, default=0, nullable=False)
    total_escalated = Column(Integer, default=0, nullable=False)
    total_false_positives = Column(Integer, default=0, nullable=False)
    total_true_positives = Column(Integer, default=0, nullable=False)

    critical_handled = Column(Integer, default=0, nullable=False)
    high_handled = Column(Integer, default=0, nullable=False)
    medium_handled = Column(Integer, default=0, nullable=False)
    low_handled = Column(Integer, default=0, nullable=False)

    avg_mttd_hours = Column(Float, nullable=True)
    avg_mttr_hours = Column(Float, nullable=True)
    avg_time_to_contain_hours = Column(Float, nullable=True)
    avg_time_to_close_hours = Column(Float, nullable=True)

    resolution_rate = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=True)
    escalation_rate = Column(Float, nullable=True)
    sla_compliance_rate = Column(Float, nullable=True)

    efficiency_score = Column(Float, nullable=True)
    performance_score = Column(Float, nullable=True)
    accuracy_score = Column(Float, nullable=True)
    overall_score = Column(Float, nullable=True)

    performance_grade = Column(String(4), nullable=True)
    performance_tier = Column(String(32), nullable=True)

    top_attack_categories = Column(String(512), nullable=True)
    top_mitre_tactics = Column(String(512), nullable=True)
    unique_attack_types = Column(Integer, default=0, nullable=False)

    notes = Column(String(1024), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("analyst_username", "period_start", "period_type", name="uq_analyst_period"),
        Index("ix_analyst_metrics_period", "period_start", "period_end"),
        Index("ix_analyst_metrics_score", "overall_score"),
    )

    def __repr__(self):
        return f"<AnalystMetrics analyst={self.analyst_username} period={self.period_type} score={self.overall_score}>"