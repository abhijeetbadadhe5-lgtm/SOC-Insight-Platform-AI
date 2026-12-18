from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, Float, ForeignKey, BigInteger, Index
from sqlalchemy.sql import func
from app.database.base import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    report_id = Column(String(128), unique=True, index=True, nullable=False)
    generated_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    title = Column(String(512), nullable=False)
    report_type = Column(String(64), nullable=False, index=True)
    report_format = Column(String(16), nullable=False)
    description = Column(Text, nullable=True)

    period_type = Column(String(32), nullable=True)
    period_start = Column(DateTime(timezone=True), nullable=True, index=True)
    period_end = Column(DateTime(timezone=True), nullable=True, index=True)

    status = Column(String(32), default="generating", nullable=False, index=True)
    error_message = Column(Text, nullable=True)

    file_path = Column(String(1024), nullable=True)
    file_name = Column(String(512), nullable=True)
    file_size = Column(BigInteger, nullable=True)

    total_incidents = Column(Integer, nullable=True)
    critical_incidents = Column(Integer, nullable=True)
    high_incidents = Column(Integer, nullable=True)
    medium_incidents = Column(Integer, nullable=True)
    low_incidents = Column(Integer, nullable=True)

    mttd_hours = Column(Float, nullable=True)
    mttr_hours = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=True)
    closure_rate = Column(Float, nullable=True)
    detection_rate = Column(Float, nullable=True)

    security_posture_score = Column(Integer, nullable=True)
    soc_maturity_score = Column(Integer, nullable=True)
    ir_effectiveness_score = Column(Integer, nullable=True)
    risk_score = Column(Float, nullable=True)
    soc_maturity_level = Column(String(32), nullable=True)

    ai_executive_summary = Column(Text, nullable=True)
    ai_threat_intel = Column(Text, nullable=True)
    ai_recommendations = Column(Text, nullable=True)
    ai_risk_assessment = Column(Text, nullable=True)
    compliance_mapping = Column(Text, nullable=True)
    mitre_coverage_summary = Column(Text, nullable=True)

    generation_duration_seconds = Column(Float, nullable=True)
    include_charts = Column(Boolean, default=True)
    include_executive_summary = Column(Boolean, default=True)
    include_mitre_mapping = Column(Boolean, default=True)
    include_compliance = Column(Boolean, default=True)
    include_recommendations = Column(Boolean, default=True)

    scheduled = Column(Boolean, default=False, nullable=False)
    schedule_id = Column(String(128), nullable=True, index=True)
    download_count = Column(Integer, default=0, nullable=False)
    last_downloaded_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_reports_type_status", "report_type", "status"),
        Index("ix_reports_period", "period_start", "period_end"),
        Index("ix_reports_user_type", "generated_by", "report_type"),
    )

    def __repr__(self):
        return f"<Report id={self.id} report_id={self.report_id} type={self.report_type} status={self.status}>"