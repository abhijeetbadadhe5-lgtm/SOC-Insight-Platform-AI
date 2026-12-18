from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Index
from sqlalchemy.sql import func
from app.database.base import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    username = Column(String(64), nullable=True, index=True)
    user_role = Column(String(32), nullable=True)

    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(64), nullable=True, index=True)
    resource_id = Column(String(128), nullable=True)
    resource_name = Column(String(256), nullable=True)

    status = Column(String(16), default="success", nullable=False, index=True)
    details = Column(Text, nullable=True)
    changes_before = Column(Text, nullable=True)
    changes_after = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)

    ip_address = Column(String(64), nullable=True, index=True)
    user_agent = Column(String(512), nullable=True)
    endpoint = Column(String(256), nullable=True)
    http_method = Column(String(16), nullable=True)
    session_id = Column(String(128), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        Index("ix_audit_user_action", "user_id", "action"),
        Index("ix_audit_resource", "resource_type", "resource_id"),
        Index("ix_audit_created_action", "created_at", "action"),
        Index("ix_audit_status_action", "status", "action"),
    )

    def __repr__(self):
        return f"<AuditLog user={self.username} action={self.action} resource={self.resource_type}>"