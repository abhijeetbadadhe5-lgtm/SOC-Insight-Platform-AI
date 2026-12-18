from pydantic import BaseModel, Field, field_validator
from typing import Optional, List
from datetime import datetime


class UploadResponse(BaseModel):
    upload_id: str
    filename: str
    file_type: str
    file_size_bytes: int
    status: str
    message: str
    check_status_url: str


class UploadStatusResponse(BaseModel):
    upload_id: str
    filename: str
    file_type: str
    file_size_bytes: int
    status: str
    source_format: Optional[str]
    detected_tool: Optional[str]
    total_rows: int
    incidents_extracted: int
    incidents_skipped: int
    incidents_failed: int
    duplicate_rows: int
    parse_duration_seconds: Optional[float]
    normalization_duration_seconds: Optional[float]
    date_range_start: Optional[datetime]
    date_range_end: Optional[datetime]
    severity_breakdown: Optional[str]
    uploaded_at: Optional[datetime]
    processing_started_at: Optional[datetime]
    processed_at: Optional[datetime]
    error_message: Optional[str]
    warning_messages: Optional[str]

    class Config:
        from_attributes = True


class UploadSummary(BaseModel):
    upload_id: str
    filename: str
    file_type: str
    file_size_bytes: int
    status: str
    incidents_extracted: int
    incidents_skipped: int
    uploaded_by: Optional[int]
    uploaded_at: Optional[datetime]
    processed_at: Optional[datetime]
    error_message: Optional[str]

    class Config:
        from_attributes = True


class UploadListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    uploads: List[UploadSummary]


class BatchUploadResponse(BaseModel):
    success: bool
    total_files: int
    queued: int
    rejected: int
    results: List[dict]


class UploadDeleteRequest(BaseModel):
    delete_incidents: bool = Field(default=False)


class SupportedFormat(BaseModel):
    extension: str
    description: str
    sources: List[str]


class SupportedFormatsResponse(BaseModel):
    supported_formats: List[SupportedFormat]
    max_file_size_mb: int
    max_batch_files: int
    required_fields: List[str]
    optional_fields: List[str]