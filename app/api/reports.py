from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from typing import Optional, List
from datetime import datetime, timedelta
from pathlib import Path
import uuid
import logging

from app.database.session import get_db
from app.config import settings
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.report import Report
from app.models.report_schedule import ReportSchedule
from app.schemas.report import (
    ReportGenerateRequest,
    ReportResponse,
    ReportSummary,
    ReportListResponse,
    ScheduleCreateRequest,
    ScheduleUpdateRequest,
    ScheduleResponse,
    ScheduleListResponse,
)

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.reports")


def resolve_period(period_type: Optional[str], date_from: Optional[str], date_to: Optional[str]):
    now = datetime.utcnow()
    if date_from and date_to:
        return datetime.fromisoformat(date_from), datetime.fromisoformat(date_to)

    if period_type == "quarterly":
        return now - timedelta(days=90), now
    elif period_type == "halfyearly":
        return now - timedelta(days=180), now
    elif period_type == "monthly":
        return now - timedelta(days=30), now
    elif period_type == "yearly":
        return now - timedelta(days=365), now
    else:
        return now - timedelta(days=90), now


def generate_report_background(
    report_id: str,
    report_type: str,
    report_format: str,
    period_start: datetime,
    period_end: datetime,
    options: dict,
    db_url: str,
):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import time

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()

    try:
        report = db.query(Report).filter(Report.report_id == report_id).first()
        if not report:
            return

        start_time = time.time()

        from app.models.incident import Incident

        incidents = db.query(Incident).filter(Incident.detected_at.between(period_start, period_end)).all()
        total = len(incidents)
        critical = sum(1 for i in incidents if i.severity == "critical")
        high = sum(1 for i in incidents if i.severity == "high")
        medium = sum(1 for i in incidents if i.severity == "medium")
        low = sum(1 for i in incidents if i.severity == "low")
        false_positives = sum(1 for i in incidents if i.false_positive)
        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])

        fp_rate = round((false_positives / total * 100) if total > 0 else 0, 2)
        closure_rate = round((resolved / total * 100) if total > 0 else 0, 2)
        detection_rate = round(100 - fp_rate, 2)

        mttd_values = [
            (i.responded_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.responded_at and i.detected_at and i.responded_at > i.detected_at
        ]
        mttr_values = [
            (i.resolved_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at
        ]
        mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0
        mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0

        posture_score = min(100, int(detection_rate * 0.3 + closure_rate * 0.3 + max(0, 100 - mttr * 4) * 0.4))

        if posture_score >= 81:
            maturity_level = "Optimizing"
        elif posture_score >= 61:
            maturity_level = "Managed"
        elif posture_score >= 41:
            maturity_level = "Defined"
        elif posture_score >= 21:
            maturity_level = "Developing"
        else:
            maturity_level = "Initial"

        if report_format == "pdf":
            from app.services.reports.pdf_generator import PDFGenerator
            generator = PDFGenerator()
        elif report_format == "docx":
            from app.services.reports.docx_generator import DOCXGenerator
            generator = DOCXGenerator()
        else:
            from app.services.reports.excel_generator import ExcelGenerator
            generator = ExcelGenerator()

        report_data = {
            "report_id": report_id,
            "report_type": report_type,
            "period_start": period_start,
            "period_end": period_end,
            "total_incidents": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "false_positive_rate": fp_rate,
            "closure_rate": closure_rate,
            "detection_rate": detection_rate,
            "mttd_hours": mttd,
            "mttr_hours": mttr,
            "posture_score": posture_score,
            "maturity_level": maturity_level,
            "incidents": incidents,
            "options": options,
        }

        file_ext = {"pdf": "pdf", "docx": "docx", "excel": "xlsx"}[report_format]
        file_name = f"{report_type}_{report_id}.{file_ext}"
        file_path = settings.REPORTS_DIR / file_name

        generator.generate(report_data, file_path)

        duration = round(time.time() - start_time, 2)
        file_size = file_path.stat().st_size if file_path.exists() else 0

        report.status = "completed"
        report.file_path = str(file_path)
        report.file_name = file_name
        report.file_size = file_size
        report.total_incidents = total
        report.critical_incidents = critical
        report.high_incidents = high
        report.medium_incidents = medium
        report.low_incidents = low
        report.mttd_hours = mttd
        report.mttr_hours = mttr
        report.false_positive_rate = fp_rate
        report.closure_rate = closure_rate
        report.detection_rate = detection_rate
        report.security_posture_score = posture_score
        report.soc_maturity_score = posture_score
        report.soc_maturity_level = maturity_level
        report.generation_duration_seconds = duration
        report.completed_at = datetime.utcnow()
        db.commit()

        logger.info(f"Report {report_id} generated successfully in {duration}s")

    except Exception as e:
        logger.error(f"Report generation failed for {report_id}: {e}")
        try:
            report = db.query(Report).filter(Report.report_id == report_id).first()
            if report:
                report.status = "failed"
                report.error_message = str(e)
                db.commit()
        except SQLAlchemyError:
            pass
    finally:
        db.close()


@router.post("/generate", status_code=status.HTTP_202_ACCEPTED)
def generate_report(
    request: ReportGenerateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("generate_reports")),
):
    period_start, period_end = resolve_period(request.period_type, request.date_from, request.date_to)

    report_id = str(uuid.uuid4())
    title = request.title or f"{request.report_type.replace('_', ' ').title()} Report"

    new_report = Report(
        report_id=report_id,
        generated_by=current_user.id,
        title=title,
        report_type=request.report_type,
        report_format=request.report_format,
        description=request.description,
        period_type=request.period_type,
        period_start=period_start,
        period_end=period_end,
        status="generating",
        include_charts=request.include_charts,
        include_executive_summary=request.include_executive_summary,
        include_mitre_mapping=request.include_mitre_mapping,
        include_compliance=request.include_compliance,
        include_recommendations=request.include_recommendations,
        created_at=datetime.utcnow(),
    )
    db.add(new_report)
    db.commit()

    options = {
        "include_charts": request.include_charts,
        "include_executive_summary": request.include_executive_summary,
        "include_mitre_mapping": request.include_mitre_mapping,
        "include_compliance": request.include_compliance,
        "include_recommendations": request.include_recommendations,
        "compliance_frameworks": request.compliance_frameworks or settings.COMPLIANCE_FRAMEWORKS,
    }

    background_tasks.add_task(
        generate_report_background,
        report_id=report_id,
        report_type=request.report_type,
        report_format=request.report_format,
        period_start=period_start,
        period_end=period_end,
        options=options,
        db_url=settings.DATABASE_URL,
    )

    logger.info(f"Report generation queued: {report_id} ({request.report_type}, {request.report_format}) by {current_user.username}")

    return {
        "success": True,
        "report_id": report_id,
        "title": title,
        "status": "generating",
        "message": "Report generation started",
        "check_status_url": f"/api/v1/reports/{report_id}",
    }


@router.get("/", response_model=ReportListResponse)
def list_reports(
    skip: int = 0,
    limit: int = 20,
    report_type: Optional[str] = None,
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_reports")),
):
    query = db.query(Report)

    if current_user.role not in ["admin", "soc_manager"]:
        query = query.filter(Report.generated_by == current_user.id)

    if report_type:
        query = query.filter(Report.report_type == report_type)
    if status_filter:
        query = query.filter(Report.status == status_filter)

    total = query.count()
    reports = query.order_by(Report.created_at.desc()).offset(skip).limit(limit).all()

    return {"total": total, "skip": skip, "limit": limit, "reports": reports}


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_reports")),
):
    report = db.query(Report).filter(Report.report_id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    if report.generated_by != current_user.id and current_user.role not in ["admin", "soc_manager"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    return report


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_reports")),
):
    report = db.query(Report).filter(Report.report_id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    if report.status != "completed":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Report status is '{report.status}', not ready for download")

    file_path = Path(report.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file not found on disk")

    report.download_count = (report.download_count or 0) + 1
    report.last_downloaded_at = datetime.utcnow()
    db.commit()

    content_types = {
        "pdf": "application/pdf",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "excel": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }

    return FileResponse(
        path=str(file_path),
        filename=report.file_name,
        media_type=content_types.get(report.report_format, "application/octet-stream"),
    )


@router.delete("/{report_id}")
def delete_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("generate_reports")),
):
    report = db.query(Report).filter(Report.report_id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    if report.file_path:
        file_path = Path(report.file_path)
        if file_path.exists():
            file_path.unlink()

    db.delete(report)
    db.commit()

    return {"success": True, "message": f"Report {report_id} deleted"}


@router.get("/types/list")
def list_report_types(current_user: User = Depends(get_current_user)):
    return {
        "report_types": [
            {"id": "quarterly_ir", "name": "Quarterly Incident Response Report", "period": "3 months"},
            {"id": "halfyearly_soc", "name": "Half-Yearly SOC Efficacy Report", "period": "6 months"},
            {"id": "executive_security", "name": "Executive Security Report", "period": "custom"},
            {"id": "risk_assessment", "name": "Risk Assessment Report", "period": "custom"},
            {"id": "management_dashboard", "name": "Management Dashboard Report", "period": "custom"},
        ],
        "formats": ["pdf", "docx", "excel"],
    }


@router.post("/schedules", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED)
def create_schedule(
    schedule_data: ScheduleCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("schedule_reports")),
):
    schedule_id = str(uuid.uuid4())

    new_schedule = ReportSchedule(
        schedule_id=schedule_id,
        created_by=current_user.id,
        name=schedule_data.name,
        description=schedule_data.description,
        report_type=schedule_data.report_type,
        report_format=schedule_data.report_format,
        period_type=schedule_data.period_type,
        frequency=schedule_data.frequency,
        day_of_week=schedule_data.day_of_week,
        day_of_month=schedule_data.day_of_month,
        hour=schedule_data.hour,
        minute=schedule_data.minute,
        is_active=True,
        email_recipients=schedule_data.email_recipients,
        include_charts=schedule_data.include_charts,
        include_executive_summary=schedule_data.include_executive_summary,
        include_mitre_mapping=schedule_data.include_mitre_mapping,
        include_compliance=schedule_data.include_compliance,
        include_recommendations=schedule_data.include_recommendations,
        total_runs=0,
        successful_runs=0,
        failed_runs=0,
        created_at=datetime.utcnow(),
    )

    db.add(new_schedule)
    db.commit()
    db.refresh(new_schedule)

    logger.info(f"Report schedule '{schedule_data.name}' created by {current_user.username}")
    return new_schedule


@router.get("/schedules/list", response_model=ScheduleListResponse)
def list_schedules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("schedule_reports")),
):
    query = db.query(ReportSchedule)
    if current_user.role not in ["admin", "soc_manager"]:
        query = query.filter(ReportSchedule.created_by == current_user.id)

    schedules = query.order_by(ReportSchedule.created_at.desc()).all()
    return {"total": len(schedules), "schedules": schedules}


@router.put("/schedules/{schedule_id}", response_model=ScheduleResponse)
def update_schedule(
    schedule_id: str,
    update_data: ScheduleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("schedule_reports")),
):
    schedule = db.query(ReportSchedule).filter(ReportSchedule.schedule_id == schedule_id).first()
    if not schedule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")

    update_dict = update_data.model_dump(exclude_unset=True)
    for field, value in update_dict.items():
        setattr(schedule, field, value)

    schedule.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(schedule)

    return schedule


@router.delete("/schedules/{schedule_id}")
def delete_schedule(
    schedule_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("schedule_reports")),
):
    schedule = db.query(ReportSchedule).filter(ReportSchedule.schedule_id == schedule_id).first()
    if not schedule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")

    db.delete(schedule)
    db.commit()

    return {"success": True, "message": f"Schedule {schedule_id} deleted"}


@router.post("/schedules/{schedule_id}/run-now")
def run_schedule_now(
    schedule_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("schedule_reports")),
):
    schedule = db.query(ReportSchedule).filter(ReportSchedule.schedule_id == schedule_id).first()
    if not schedule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")

    period_start, period_end = resolve_period(schedule.period_type, None, None)
    report_id = str(uuid.uuid4())

    new_report = Report(
        report_id=report_id,
        generated_by=current_user.id,
        title=f"{schedule.name} (Manual Run)",
        report_type=schedule.report_type,
        report_format=schedule.report_format,
        period_type=schedule.period_type,
        period_start=period_start,
        period_end=period_end,
        status="generating",
        scheduled=True,
        schedule_id=schedule_id,
        created_at=datetime.utcnow(),
    )
    db.add(new_report)

    schedule.total_runs = (schedule.total_runs or 0) + 1
    schedule.last_run_at = datetime.utcnow()
    schedule.last_report_id = report_id
    db.commit()

    options = {
        "include_charts": schedule.include_charts,
        "include_executive_summary": schedule.include_executive_summary,
        "include_mitre_mapping": schedule.include_mitre_mapping,
        "include_compliance": schedule.include_compliance,
        "include_recommendations": schedule.include_recommendations,
    }

    background_tasks.add_task(
        generate_report_background,
        report_id=report_id,
        report_type=schedule.report_type,
        report_format=schedule.report_format,
        period_start=period_start,
        period_end=period_end,
        options=options,
        db_url=settings.DATABASE_URL,
    )

    return {"success": True, "report_id": report_id, "message": "Scheduled report triggered manually"}