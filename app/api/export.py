from fastapi import APIRouter, Depends, HTTPException, status, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from typing import Optional, List
from datetime import datetime, timedelta
import io
import csv
import json
import logging

from app.database.session import get_db
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.incident import Incident
from app.models.alert import Alert

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.export")


def parse_date_range(date_from: Optional[str], date_to: Optional[str]):
    now = datetime.utcnow()
    start = datetime.fromisoformat(date_from) if date_from else now - timedelta(days=90)
    end = datetime.fromisoformat(date_to) if date_to else now
    return start, end


INCIDENT_EXPORT_FIELDS = [
    "incident_id", "title", "severity", "status", "attack_category",
    "source_ip", "destination_ip", "affected_host", "affected_user",
    "source_tool", "mitre_tactic", "mitre_technique", "mitre_technique_id",
    "assigned_analyst", "false_positive", "risk_score",
    "detected_at", "responded_at", "resolved_at", "mttd_hours", "mttr_hours",
]


@router.get("/incidents/csv")
def export_incidents_csv(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    severity: Optional[List[str]] = Query(default=None),
    status_filter: Optional[List[str]] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("export_data")),
):
    start, end = parse_date_range(date_from, date_to)

    query = db.query(Incident).filter(Incident.detected_at.between(start, end))
    if severity:
        query = query.filter(Incident.severity.in_(severity))
    if status_filter:
        query = query.filter(Incident.status.in_(status_filter))

    incidents = query.order_by(Incident.detected_at.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(INCIDENT_EXPORT_FIELDS)

    for incident in incidents:
        row = []
        for field in INCIDENT_EXPORT_FIELDS:
            value = getattr(incident, field, None)
            if isinstance(value, datetime):
                value = value.isoformat()
            row.append(value if value is not None else "")
        writer.writerow(row)

    output.seek(0)
    filename = f"incidents_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"

    logger.info(f"CSV export of {len(incidents)} incidents by {current_user.username}")

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/incidents/json")
def export_incidents_json(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    severity: Optional[List[str]] = Query(default=None),
    status_filter: Optional[List[str]] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("export_data")),
):
    start, end = parse_date_range(date_from, date_to)

    query = db.query(Incident).filter(Incident.detected_at.between(start, end))
    if severity:
        query = query.filter(Incident.severity.in_(severity))
    if status_filter:
        query = query.filter(Incident.status.in_(status_filter))

    incidents = query.order_by(Incident.detected_at.desc()).all()

    data = []
    for incident in incidents:
        row = {}
        for field in INCIDENT_EXPORT_FIELDS:
            value = getattr(incident, field, None)
            if isinstance(value, datetime):
                value = value.isoformat()
            row[field] = value
        data.append(row)

    json_str = json.dumps({"total": len(data), "exported_at": datetime.utcnow().isoformat(), "incidents": data}, indent=2)
    filename = f"incidents_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"

    logger.info(f"JSON export of {len(incidents)} incidents by {current_user.username}")

    return StreamingResponse(
        iter([json_str]),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/incidents/excel")
def export_incidents_excel(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    severity: Optional[List[str]] = Query(default=None),
    status_filter: Optional[List[str]] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("export_data")),
):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    start, end = parse_date_range(date_from, date_to)

    query = db.query(Incident).filter(Incident.detected_at.between(start, end))
    if severity:
        query = query.filter(Incident.severity.in_(severity))
    if status_filter:
        query = query.filter(Incident.status.in_(status_filter))

    incidents = query.order_by(Incident.detected_at.desc()).all()

    wb = Workbook()
    ws = wb.active
    ws.title = "Incidents Export"

    header_fill = PatternFill(start_color="1A2238", end_color="1A2238", fill_type="solid")
    header_font = Font(color="00D9FF", bold=True, size=11)

    for col_idx, field in enumerate(INCIDENT_EXPORT_FIELDS, start=1):
        cell = ws.cell(row=1, column=col_idx, value=field.replace("_", " ").title())
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center")

    severity_colors = {
        "critical": "FF0040", "high": "FF6B35", "medium": "FFD700",
        "low": "00BFFF", "info": "9B59B6",
    }

    for row_idx, incident in enumerate(incidents, start=2):
        for col_idx, field in enumerate(INCIDENT_EXPORT_FIELDS, start=1):
            value = getattr(incident, field, None)
            if isinstance(value, datetime):
                value = value.strftime("%Y-%m-%d %H:%M:%S")
            ws.cell(row=row_idx, column=col_idx, value=value if value is not None else "")

        sev_color = severity_colors.get(incident.severity, "FFFFFF")
        ws.cell(row=row_idx, column=3).fill = PatternFill(start_color=sev_color, end_color=sev_color, fill_type="solid")

    for col_idx in range(1, len(INCIDENT_EXPORT_FIELDS) + 1):
        ws.column_dimensions[get_column_letter(col_idx)].width = 20

    ws.freeze_panes = "A2"

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)

    filename = f"incidents_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.xlsx"
    logger.info(f"Excel export of {len(incidents)} incidents by {current_user.username}")

    return StreamingResponse(
        buffer,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/alerts/csv")
def export_alerts_csv(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    severity: Optional[List[str]] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("export_data")),
):
    start, end = parse_date_range(date_from, date_to)

    query = db.query(Alert).filter(Alert.first_seen_at.between(start, end))
    if severity:
        query = query.filter(Alert.severity.in_(severity))

    alerts = query.order_by(Alert.first_seen_at.desc()).all()

    fields = [
        "alert_id", "title", "severity", "status", "alert_type", "source_tool",
        "source_ip", "destination_ip", "affected_host", "mitre_technique_id",
        "false_positive", "alert_count", "first_seen_at", "last_seen_at",
    ]

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(fields)

    for alert in alerts:
        row = []
        for field in fields:
            value = getattr(alert, field, None)
            if isinstance(value, datetime):
                value = value.isoformat()
            row.append(value if value is not None else "")
        writer.writerow(row)

    output.seek(0)
    filename = f"alerts_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/dashboard-summary/pdf")
def export_dashboard_summary_pdf(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("export_data")),
):
    from app.services.reports.pdf_generator import PDFGenerator

    start, end = parse_date_range(date_from, date_to)
    incidents = db.query(Incident).filter(Incident.detected_at.between(start, end)).all()
    total = len(incidents)

    if total == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No incident data available for export")

    critical = sum(1 for i in incidents if i.severity == "critical")
    high = sum(1 for i in incidents if i.severity == "high")
    medium = sum(1 for i in incidents if i.severity == "medium")
    low = sum(1 for i in incidents if i.severity == "low")
    false_positives = sum(1 for i in incidents if i.false_positive)
    resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])

    report_data = {
        "report_id": "dashboard_export",
        "report_type": "management_dashboard",
        "period_start": start,
        "period_end": end,
        "total_incidents": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "false_positive_rate": round((false_positives / total * 100), 2),
        "closure_rate": round((resolved / total * 100), 2),
        "detection_rate": round(100 - (false_positives / total * 100), 2),
        "mttd_hours": 0,
        "mttr_hours": 0,
        "posture_score": 0,
        "maturity_level": "Defined",
        "incidents": incidents,
        "options": {"include_charts": True, "include_executive_summary": False},
    }

    generator = PDFGenerator()
    buffer = io.BytesIO()
    generator.generate_to_buffer(report_data, buffer)
    buffer.seek(0)

    filename = f"dashboard_summary_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"

    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/formats/list")
def list_export_formats(current_user: User = Depends(get_current_user)):
    return {
        "formats": [
            {"format": "csv", "endpoints": ["/incidents/csv", "/alerts/csv"]},
            {"format": "json", "endpoints": ["/incidents/json"]},
            {"format": "excel", "endpoints": ["/incidents/excel"]},
            {"format": "pdf", "endpoints": ["/dashboard-summary/pdf"]},
        ]
    }