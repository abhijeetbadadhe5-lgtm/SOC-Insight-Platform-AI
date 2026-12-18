from sqlalchemy import Column, Integer, String, DateTime, BigInteger, Text, Boolean, Float, ForeignKey, Index
from sqlalchemy.sql import func
from app.database.base import Base


class FileUpload(Base):
    __tablename__ = "file_uploads"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    upload_id = Column(String(128), unique=True, index=True, nullable=False)
    uploaded_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    original_filename = Column(String(512), nullable=False)
    stored_filename = Column(String(512), nullable=False)
    file_path = Column(String(1024), nullable=False)
    file_size = Column(BigInteger, default=0, nullable=False)
    file_type = Column(String(16), nullable=False, index=True)
    mime_type = Column(String(128), nullable=True)
    file_hash_md5 = Column(String(32), nullable=True)
    file_hash_sha256 = Column(String(64), nullable=True)

    source_format = Column(String(64), nullable=True)
    detected_tool = Column(String(128), nullable=True)

    status = Column(String(32), default="queued", nullable=False, index=True)
    error_message = Column(Text, nullable=True)
    warning_messages = Column(Text, nullable=True)

    total_rows = Column(Integer, default=0, nullable=False)
    incidents_extracted = Column(Integer, default=0, nullable=False)
    incidents_skipped = Column(Integer, default=0, nullable=False)
    incidents_failed = Column(Integer, default=0, nullable=False)
    duplicate_rows = Column(Integer, default=0, nullable=False)

    parse_duration_seconds = Column(Float, nullable=True)
    normalization_duration_seconds = Column(Float, nullable=True)

    date_range_start = Column(DateTime(timezone=True), nullable=True)
    date_range_end = Column(DateTime(timezone=True), nullable=True)
    severity_breakdown = Column(String(512), nullable=True)

    uploaded_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    processing_started_at = Column(DateTime(timezone=True), nullable=True)
    processed_at = Column(DateTime(timezone=True), nullable=True)
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    is_deleted = Column(Boolean, default=False, nullable=False)

    __table_args__ = (
        Index("ix_file_uploads_user_status", "uploaded_by", "status"),
        Index("ix_file_uploads_type_status", "file_type", "status"),
    )

    def __repr__(self):
        return f"<FileUpload id={self.id} upload_id={self.upload_id} status={self.status}>"