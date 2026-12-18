from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_
from typing import Optional, List
from datetime import datetime
import uuid
import logging

from app.database.session import get_db
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.incident import Incident
from app.schemas.incident import (
    IncidentCreate,
    IncidentUpdate,
    IncidentResponse,
    IncidentSummary,
    IncidentFilter,
    IncidentBulkUpdate,
    IncidentListResponse,
)

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.incidents")


def calculate_hours_diff(start: datetime, end: datetime) -> Optional[float]:
    if not start or not end or end < start:
        return None
    return round((end - start).total_seconds() / 3600, 2)


@router.get("/", response_model=IncidentListResponse)
def list_incidents(
    severity: Optional[List[str]] = Query(default=None),
    status_filter: Optional[List[str]] = Query(default=None, alias="status"),
    attack_category: Optional[List[str]] = Query(default=None),
    assigned_analyst: Optional[str] = None,
    false_positive: Optional[bool] = None,
    mitre_tactic: Optional[str] = None,
    mitre_technique_id: Optional[str] = None,
    source_tool: Optional[str] = None,
    upload_id: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    search: Optional[str] = None,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=500),
    sort_by: str = Query(default="detected_at"),
    sort_order: str = Query(default="desc"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_incidents")),
):
    query = db.query(Incident)

    if severity:
        query = query.filter(Incident.severity.in_(severity))
    if status_filter:
        query = query.filter(Incident.status.in_(status_filter))
    if attack_category:
        query = query.filter(Incident.attack_category.in_(attack_category))
    if assigned_analyst:
        query = query.filter(Incident.assigned_analyst == assigned_analyst)
    if false_positive is not None:
        query = query.filter(Incident.false_positive == false_positive)
    if mitre_tactic:
        query = query.filter(Incident.mitre_tactic == mitre_tactic)
    if mitre_technique_id:
        query = query.filter(Incident.mitre_technique_id == mitre_technique_id)
    if source_tool:
        query = query.filter(Incident.source_tool == source_tool)
    if upload_id:
        query = query.filter(Incident.upload_id == upload_id)
    if date_from:
        query = query.filter(Incident.detected_at >= date_from)
    if date_to:
        query = query.filter(Incident.detected_at <= date_to)
    if search:
        search_term = f"%{search}%"
        query = query.filter(
            or_(
                Incident.title.ilike(search_term),
                Incident.description.ilike(search_term),
                Incident.affected_host.ilike(search_term),
                Incident.affected_user.ilike(search_term),
                Incident.source_ip.ilike(search_term),
            )
        )

    total = query.count()

    sort_column = getattr(Incident, sort_by, Incident.detected_at)
    if sort_order == "desc":
        query = query.order_by(sort_column.desc())
    else:
        query = query.order_by(sort_column.asc())

    incidents = query.offset(skip).limit(limit).all()

    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "incidents": incidents,
    }


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


@router.post("/", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    incident_data: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident_id = incident_data.incident_id or str(uuid.uuid4())

    existing = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident with ID {incident_id} already exists",
        )

    mttd = calculate_hours_diff(incident_data.detected_at, incident_data.responded_at)
    mttr = calculate_hours_diff(incident_data.detected_at, incident_data.resolved_at)

    new_incident = Incident(
        incident_id=incident_id,
        uploaded_by=current_user.id,
        title=incident_data.title,
        description=incident_data.description,
        severity=incident_data.severity,
        status=incident_data.status,
        priority=incident_data.priority,
        attack_category=incident_data.attack_category or "Other",
        attack_subcategory=incident_data.attack_subcategory,
        attack_vector=incident_data.attack_vector,
        source_ip=incident_data.source_ip,
        destination_ip=incident_data.destination_ip,
        source_port=incident_data.source_port,
        destination_port=incident_data.destination_port,
        protocol=incident_data.protocol,
        affected_host=incident_data.affected_host,
        affected_user=incident_data.affected_user,
        affected_asset=incident_data.affected_asset,
        network_segment=incident_data.network_segment,
        geo_country=incident_data.geo_country,
        geo_city=incident_data.geo_city,
        source_tool=incident_data.source_tool or "manual_entry",
        rule_id=incident_data.rule_id,
        rule_name=incident_data.rule_name,
        mitre_tactic=incident_data.mitre_tactic,
        mitre_tactic_id=incident_data.mitre_tactic_id,
        mitre_technique=incident_data.mitre_technique,
        mitre_technique_id=incident_data.mitre_technique_id,
        mitre_subtechnique=incident_data.mitre_subtechnique,
        mitre_subtechnique_id=incident_data.mitre_subtechnique_id,
        detected_at=incident_data.detected_at or datetime.utcnow(),
        responded_at=incident_data.responded_at,
        resolved_at=incident_data.resolved_at,
        mttd_hours=mttd,
        mttr_hours=mttr,
        assigned_analyst=incident_data.assigned_analyst,
        assigned_team=incident_data.assigned_team,
        false_positive=incident_data.false_positive,
        true_positive=not incident_data.false_positive,
        escalated=incident_data.escalated,
        requires_patching=incident_data.requires_patching,
        data_breach=incident_data.data_breach,
        risk_score=incident_data.risk_score,
        confidence_score=incident_data.confidence_score,
        compliance_frameworks=incident_data.compliance_frameworks,
        cve_ids=incident_data.cve_ids,
        remediation_steps=incident_data.remediation_steps,
        analyst_notes=incident_data.analyst_notes,
        tags=incident_data.tags,
        created_at=datetime.utcnow(),
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    logger.info(f"Incident {incident_id} created by {current_user.username}")
    return new_incident


@router.put("/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: str,
    update_data: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    update_dict = update_data.model_dump(exclude_unset=True)

    for field, value in update_dict.items():
        setattr(incident, field, value)

    if "responded_at" in update_dict or update_data.responded_at:
        incident.mttd_hours = calculate_hours_diff(incident.detected_at, incident.responded_at)
    if "resolved_at" in update_dict or update_data.resolved_at:
        incident.mttr_hours = calculate_hours_diff(incident.detected_at, incident.resolved_at)

    if update_data.false_positive is not None:
        incident.true_positive = not update_data.false_positive

    incident.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(incident)

    logger.info(f"Incident {incident_id} updated by {current_user.username}")
    return incident


@router.delete("/{incident_id}")
def delete_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    db.delete(incident)
    db.commit()

    logger.info(f"Incident {incident_id} deleted by {current_user.username}")
    return {"success": True, "message": f"Incident {incident_id} deleted"}


@router.post("/bulk-update")
def bulk_update_incidents(
    bulk_data: IncidentBulkUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incidents = db.query(Incident).filter(Incident.incident_id.in_(bulk_data.incident_ids)).all()

    if not incidents:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No matching incidents found")

    updated_count = 0
    for incident in incidents:
        if bulk_data.status:
            incident.status = bulk_data.status
        if bulk_data.assigned_analyst:
            incident.assigned_analyst = bulk_data.assigned_analyst
        if bulk_data.false_positive is not None:
            incident.false_positive = bulk_data.false_positive
            incident.true_positive = not bulk_data.false_positive
        if bulk_data.tags:
            incident.tags = bulk_data.tags
        incident.updated_at = datetime.utcnow()
        updated_count += 1

    db.commit()

    logger.info(f"Bulk updated {updated_count} incidents by {current_user.username}")
    return {
        "success": True,
        "message": f"{updated_count} incidents updated",
        "updated_count": updated_count,
        "requested_count": len(bulk_data.incident_ids),
    }


@router.post("/{incident_id}/escalate")
def escalate_incident(
    incident_id: str,
    escalated_to: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    incident.escalated = True
    incident.escalated_to = escalated_to
    incident.updated_at = datetime.utcnow()
    db.commit()

    logger.info(f"Incident {incident_id} escalated to {escalated_to} by {current_user.username}")
    return {"success": True, "message": f"Incident escalated to {escalated_to}"}


@router.post("/{incident_id}/close")
def close_incident(
    incident_id: str,
    closure_notes: Optional[str] = None,
    root_cause: Optional[str] = None,
    lessons_learned: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    now = datetime.utcnow()
    incident.status = "closed"
    incident.closed_at = now
    if not incident.resolved_at:
        incident.resolved_at = now
        incident.mttr_hours = calculate_hours_diff(incident.detected_at, now)
    incident.closure_notes = closure_notes
    incident.root_cause = root_cause
    incident.lessons_learned = lessons_learned
    incident.reviewed_by = current_user.username
    incident.updated_at = now
    db.commit()

    logger.info(f"Incident {incident_id} closed by {current_user.username}")
    return {"success": True, "message": "Incident closed successfully"}


@router.post("/{incident_id}/mark-false-positive")
def mark_false_positive(
    incident_id: str,
    notes: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("manage_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    incident.false_positive = True
    incident.true_positive = False
    incident.status = "false_positive"
    if notes:
        incident.analyst_notes = notes
    incident.updated_at = datetime.utcnow()
    db.commit()

    logger.info(f"Incident {incident_id} marked false positive by {current_user.username}")
    return {"success": True, "message": "Incident marked as false positive"}


@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_incidents")),
):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    events = []
    if incident.created_at:
        events.append({"timestamp": incident.created_at.isoformat(), "event": "Incident created", "type": "creation"})
    if incident.detected_at:
        events.append({"timestamp": incident.detected_at.isoformat(), "event": "Threat detected", "type": "detection"})
    if incident.responded_at:
        events.append({"timestamp": incident.responded_at.isoformat(), "event": "Analyst response initiated", "type": "response"})
    if incident.contained_at:
        events.append({"timestamp": incident.contained_at.isoformat(), "event": "Threat contained", "type": "containment"})
    if incident.resolved_at:
        events.append({"timestamp": incident.resolved_at.isoformat(), "event": "Incident resolved", "type": "resolution"})
    if incident.closed_at:
        events.append({"timestamp": incident.closed_at.isoformat(), "event": "Incident closed", "type": "closure"})

    events.sort(key=lambda x: x["timestamp"])

    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "events": events,
    }


@router.get("/categories/list")
def get_attack_categories(
    current_user: User = Depends(get_current_user),
):
    from app.config import ATTACK_CATEGORIES
    return {"categories": ATTACK_CATEGORIES}


@router.get("/statuses/list")
def get_incident_statuses(
    current_user: User = Depends(get_current_user),
):
    from app.config import INCIDENT_STATUSES
    return {"statuses": INCIDENT_STATUSES}