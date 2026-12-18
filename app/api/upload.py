from fastapi import APIRouter, UploadFile, File, Depends, HTTPException, BackgroundTasks, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from typing import List, Optional
from pathlib import Path
import uuid
import shutil
import logging
import json
from datetime import datetime

from app.database.session import get_db
from app.config import settings
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.upload import FileUpload
from app.models.incident import Incident

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.upload")

PARSER_REGISTRY = {}


def get_parser(file_extension: str, filename: str):
    try:
        if file_extension == ".csv":
            from app.services.ingestion.csv_parser import CSVParser
            return CSVParser()
        elif file_extension == ".json":
            if "wazuh" in filename.lower():
                from app.services.ingestion.wazuh_parser import WazuhParser
                return WazuhParser()
            elif "elastic" in filename.lower() or "elk" in filename.lower():
                from app.services.ingestion.elastic_parser import ElasticParser
                return ElasticParser()
            else:
                from app.services.ingestion.json_parser import JSONParser
                return JSONParser()
        elif file_extension in [".xlsx", ".xls"]:
            from app.services.ingestion.excel_parser import ExcelParser
            return ExcelParser()
        elif file_extension in [".log", ".txt"]:
            if "splunk" in filename.lower():
                from app.services.ingestion.splunk_parser import SplunkParser
                return SplunkParser()
            else:
                from app.services.ingestion.syslog_parser import SyslogParser
                return SyslogParser()
        else:
            return None
    except ImportError:
        return None


def validate_file(file: UploadFile) -> None:
    ext = Path(file.filename).suffix.lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File type '{ext}' not supported. Allowed: {settings.ALLOWED_EXTENSIONS}",
        )

    dangerous_names = ["..","//","\\","\x00"]
    for char in dangerous_names:
        if char in file.filename:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename",
            )


def save_upload(file: UploadFile, upload_id: str) -> Path:
    ext = Path(file.filename).suffix.lower()
    safe_filename = f"{upload_id}{ext}"
    dest_path = settings.UPLOAD_DIR / safe_filename
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    written = 0
    with open(dest_path, "wb") as buffer:
        while chunk := file.file.read(1024 * 1024):
            written += len(chunk)
            if written > max_bytes:
                buffer.close()
                dest_path.unlink()
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit",
                )
            buffer.write(chunk)

    return dest_path


def process_file_background(
    upload_id: str,
    file_path: Path,
    file_extension: str,
    original_filename: str,
    user_id: int,
):
    from app.database.session import SessionLocal
    from app.services.ingestion.normalizer import Normalizer
    db = SessionLocal()

    try:
        upload_record = db.query(FileUpload).filter(FileUpload.upload_id == upload_id).first()
        if not upload_record:
            return

        upload_record.status = "processing"
        db.commit()

        parser = get_parser(file_extension, original_filename)
        if not parser:
            upload_record.status = "failed"
            upload_record.error_message = f"No parser available for {file_extension}"
            db.commit()
            return

        raw_data = parser.parse(file_path)
        normalizer = Normalizer()
        normalized_incidents = normalizer.normalize(raw_data, source=original_filename)

        inserted = 0
        skipped = 0
        for incident_data in normalized_incidents:
            try:
                incident = Incident(
                    upload_id=upload_id,
                    uploaded_by=user_id,
                    incident_id=incident_data.get("incident_id") or str(uuid.uuid4()),
                    title=incident_data.get("title", "Unnamed Incident"),
                    description=incident_data.get("description", ""),
                    severity=incident_data.get("severity", "medium"),
                    status=incident_data.get("status", "open"),
                    attack_category=incident_data.get("attack_category", "Other"),
                    source_ip=incident_data.get("source_ip"),
                    destination_ip=incident_data.get("destination_ip"),
                    affected_host=incident_data.get("affected_host"),
                    affected_user=incident_data.get("affected_user"),
                    source_tool=incident_data.get("source_tool", original_filename),
                    mitre_tactic=incident_data.get("mitre_tactic"),
                    mitre_technique=incident_data.get("mitre_technique"),
                    mitre_technique_id=incident_data.get("mitre_technique_id"),
                    detected_at=incident_data.get("detected_at") or datetime.utcnow(),
                    responded_at=incident_data.get("responded_at"),
                    resolved_at=incident_data.get("resolved_at"),
                    assigned_analyst=incident_data.get("assigned_analyst"),
                    false_positive=incident_data.get("false_positive", False),
                    raw_data=json.dumps(incident_data.get("raw", {})),
                    created_at=datetime.utcnow(),
                )
                db.add(incident)
                inserted += 1
            except Exception as e:
                logger.warning(f"Skipped incident row: {e}")
                skipped += 1

        db.commit()

        upload_record.status = "completed"
        upload_record.incidents_extracted = inserted
        upload_record.incidents_skipped = skipped
        upload_record.processed_at = datetime.utcnow()
        db.commit()

        logger.info(f"Upload {upload_id} processed: {inserted} incidents inserted, {skipped} skipped")

    except Exception as e:
        logger.error(f"Background processing failed for upload {upload_id}: {e}")
        try:
            upload_record = db.query(FileUpload).filter(FileUpload.upload_id == upload_id).first()
            if upload_record:
                upload_record.status = "failed"
                upload_record.error_message = str(e)
                db.commit()
        except SQLAlchemyError:
            pass
    finally:
        db.close()


@router.post("/", status_code=status.HTTP_202_ACCEPTED)
def upload_security_log(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("upload_files")),
):
    validate_file(file)

    upload_id = str(uuid.uuid4())
    ext = Path(file.filename).suffix.lower()

    file_path = save_upload(file, upload_id)
    file_size = file_path.stat().st_size

    upload_record = FileUpload(
        upload_id=upload_id,
        original_filename=file.filename,
        stored_filename=file_path.name,
        file_path=str(file_path),
        file_size=file_size,
        file_type=ext,
        status="queued",
        uploaded_by=current_user.id,
        uploaded_at=datetime.utcnow(),
    )
    db.add(upload_record)
    db.commit()

    background_tasks.add_task(
        process_file_background,
        upload_id=upload_id,
        file_path=file_path,
        file_extension=ext,
        original_filename=file.filename,
        user_id=current_user.id,
    )

    logger.info(f"File '{file.filename}' queued for processing by {current_user.username} (upload_id={upload_id})")

    return {
        "success": True,
        "upload_id": upload_id,
        "filename": file.filename,
        "file_size_bytes": file_size,
        "file_type": ext,
        "status": "queued",
        "message": "File uploaded successfully and queued for processing",
        "check_status_url": f"/api/v1/upload/{upload_id}/status",
    }


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
def upload_batch(
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("upload_files")),
):
    if len(files) > 10:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum 10 files per batch upload",
        )

    results = []
    for file in files:
        try:
            validate_file(file)
            upload_id = str(uuid.uuid4())
            ext = Path(file.filename).suffix.lower()
            file_path = save_upload(file, upload_id)

            upload_record = FileUpload(
                upload_id=upload_id,
                original_filename=file.filename,
                stored_filename=file_path.name,
                file_path=str(file_path),
                file_size=file_path.stat().st_size,
                file_type=ext,
                status="queued",
                uploaded_by=current_user.id,
                uploaded_at=datetime.utcnow(),
            )
            db.add(upload_record)

            background_tasks.add_task(
                process_file_background,
                upload_id=upload_id,
                file_path=file_path,
                file_extension=ext,
                original_filename=file.filename,
                user_id=current_user.id,
            )

            results.append({
                "filename": file.filename,
                "upload_id": upload_id,
                "status": "queued",
                "error": None,
            })
        except HTTPException as e:
            results.append({
                "filename": file.filename,
                "upload_id": None,
                "status": "rejected",
                "error": e.detail,
            })

    db.commit()

    return {
        "success": True,
        "total_files": len(files),
        "queued": sum(1 for r in results if r["status"] == "queued"),
        "rejected": sum(1 for r in results if r["status"] == "rejected"),
        "results": results,
    }


@router.get("/{upload_id}/status")
def get_upload_status(
    upload_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    upload = db.query(FileUpload).filter(FileUpload.upload_id == upload_id).first()
    if not upload:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload not found")

    if upload.uploaded_by != current_user.id and current_user.role not in ["admin", "soc_manager"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    return {
        "upload_id": upload.upload_id,
        "filename": upload.original_filename,
        "file_type": upload.file_type,
        "file_size_bytes": upload.file_size,
        "status": upload.status,
        "incidents_extracted": upload.incidents_extracted,
        "incidents_skipped": upload.incidents_skipped,
        "uploaded_at": upload.uploaded_at.isoformat() if upload.uploaded_at else None,
        "processed_at": upload.processed_at.isoformat() if upload.processed_at else None,
        "error_message": upload.error_message,
    }


@router.get("/history")
def get_upload_history(
    skip: int = 0,
    limit: int = 20,
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(FileUpload)

    if current_user.role not in ["admin", "soc_manager"]:
        query = query.filter(FileUpload.uploaded_by == current_user.id)

    if status_filter:
        query = query.filter(FileUpload.status == status_filter)

    total = query.count()
    uploads = query.order_by(FileUpload.uploaded_at.desc()).offset(skip).limit(limit).all()

    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "uploads": [
            {
                "upload_id": u.upload_id,
                "filename": u.original_filename,
                "file_type": u.file_type,
                "file_size_bytes": u.file_size,
                "status": u.status,
                "incidents_extracted": u.incidents_extracted,
                "incidents_skipped": u.incidents_skipped,
                "uploaded_by": u.uploaded_by,
                "uploaded_at": u.uploaded_at.isoformat() if u.uploaded_at else None,
                "processed_at": u.processed_at.isoformat() if u.processed_at else None,
                "error_message": u.error_message,
            }
            for u in uploads
        ],
    }


@router.delete("/{upload_id}")
def delete_upload(
    upload_id: str,
    delete_incidents: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    upload = db.query(FileUpload).filter(FileUpload.upload_id == upload_id).first()
    if not upload:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload not found")

    if upload.uploaded_by != current_user.id and current_user.role not in ["admin", "soc_manager"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    file_path = Path(upload.file_path)
    if file_path.exists():
        file_path.unlink()

    if delete_incidents:
        deleted_count = db.query(Incident).filter(Incident.upload_id == upload_id).delete()
        logger.info(f"Deleted {deleted_count} incidents from upload {upload_id}")

    db.delete(upload)
    db.commit()

    return {
        "success": True,
        "message": f"Upload {upload_id} deleted",
        "incidents_deleted": delete_incidents,
    }


@router.get("/supported-formats")
def get_supported_formats():
    return {
        "supported_formats": [
            {
                "extension": ".csv",
                "description": "CSV logs from any SIEM or security tool",
                "sources": ["Generic SIEM", "Custom exports", "Splunk CSV exports"],
            },
            {
                "extension": ".json",
                "description": "JSON security event logs",
                "sources": ["Wazuh alerts", "Elasticsearch/ELK Stack", "Generic JSON logs"],
            },
            {
                "extension": ".xlsx / .xls",
                "description": "Excel spreadsheet with incident data",
                "sources": ["SIEM exports", "Manual incident tracking", "Vulnerability management tools"],
            },
            {
                "extension": ".log",
                "description": "Raw log files",
                "sources": ["Syslog", "Application logs", "Firewall logs"],
            },
            {
                "extension": ".txt",
                "description": "Text-based log files",
                "sources": ["Splunk exports", "Custom log formats"],
            },
        ],
        "max_file_size_mb": settings.MAX_UPLOAD_SIZE_MB,
        "max_batch_files": 10,
        "required_fields": ["timestamp/date", "severity/level", "description/message"],
        "optional_fields": [
            "source_ip", "destination_ip", "affected_host", "affected_user",
            "attack_category", "status", "assigned_analyst", "mitre_technique",
        ],
    }
