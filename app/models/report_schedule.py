from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, ForeignKey, Index
from sqlalchemy.sql import func
from app.database.base import Base


class ReportSchedule(Base):
    __tablename__ = "report_schedules"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    schedule_id = Column(String(128), unique=True, index=True, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    name = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)

    report_type = Column(String(64), nullable=False)
    report_format = Column(String(16), default="pdf", nullable=False)
    period_type = Column(String(32), nullable=False)

    frequency = Column(String(32), nullable=False)
    cron_expression = Column(String(64), nullable=True)
    day_of_week = Column(Integer, nullable=True)
    day_of_month = Column(Integer, nullable=True)
    hour = Column(Integer, default=8, nullable=False)
    minute = Column(Integer, default=0, nullable=False)

    is_active = Column(Boolean, default=True, nullable=False, index=True)
    email_recipients = Column(Text, nullable=True)
    include_charts = Column(Boolean, default=True, nullable=False)
    include_executive_summary = Column(Boolean, default=True, nullable=False)
    include_mitre_mapping = Column(Boolean, default=True, nullable=False)
    include_compliance = Column(Boolean, default=True, nullable=False)
    include_recommendations = Column(Boolean, default=True, nullable=False)

    last_run_at = Column(DateTime(timezone=True), nullable=True)
    last_run_status = Column(String(32), nullable=True)
    last_report_id = Column(String(128), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True, index=True)
    total_runs = Column(Integer, default=0, nullable=False)
    successful_runs = Column(Integer, default=0, nullable=False)
    failed_runs = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_schedules_active_next_run", "is_active", "next_run_at"),
        Index("ix_schedules_user_type", "created_by", "report_type"),
    )

    def __repr__(self):
        return f"<ReportSchedule id={self.id} name={self.name} frequency={self.frequency} active={self.is_active}>"