from fastapi import APIRouter, Depends, HTTPException, status, WebSocket, WebSocketDisconnect, Query
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from typing import Dict
import json
import logging
import uuid

from app.database.session import get_db, SessionLocal
from app.core.dependencies import verify_api_key
from app.core.security import verify_token
from app.models.user import User
from app.models.incident import Incident
from app.schemas.stream import (
    StreamIngestRequest,
    StreamIngestResponse,
    AgentHeartbeat,
)
from app.services.ingestion.normalizer import Normalizer
from app.services.ingestion.syslog_parser import SyslogParser
from app.services.ingestion.wazuh_parser import WazuhParser
from app.services.rules.rule_engine import rule_engine
from app.services.realtime.connection_manager import manager

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.stream")


def extract_structured_records(source: str, events: list) -> list:
    """
    Real-time events arrive either as raw text (one syslog/CEF/RFC3164 line
    per event) or as raw structured alerts (e.g. a Wazuh JSON alert). This
    runs them through the same per-record extraction logic the file-upload
    parsers already use, so a streamed event ends up with the same shape
    (title, severity, source_ip, mitre_*...) the Normalizer expects -
    instead of duplicating that extraction logic here.
    """
    records = []

    if source == "wazuh":
        parser = WazuhParser()
        for event in events:
            alert = event.get("raw", event) if isinstance(event, dict) else event
            if not isinstance(alert, dict):
                continue
            try:
                records.append(parser._parse_alert(alert))
            except Exception as e:
                logger.warning(f"Failed to parse streamed Wazuh alert: {e}")

    elif source in ("syslog", "cef", "leef", "rfc3164", "rfc5424"):
        parser = SyslogParser()
        for event in events:
            raw = event.get("raw", event) if isinstance(event, dict) else event
            line = raw.get("line") if isinstance(raw, dict) else str(raw)
            if not line:
                continue
            try:
                parsed = None
                if "CEF:" in line:
                    parsed = parser._parse_cef_line(line)
                if not parsed and line.startswith("<"):
                    parsed = parser._parse_rfc3164_line(line)
                if not parsed:
                    parsed = parser._parse_generic_line(line)
                if parsed:
                    records.append(parsed)
            except Exception as e:
                logger.warning(f"Failed to parse streamed log line: {e}")

    else:
        # "generic"/"json": the sender already provides normalizer-ready
        # fields directly (title, severity, source_ip, ...) rather than raw text.
        for event in events:
            record = event.get("raw", event) if isinstance(event, dict) and "raw" in event else event
            if isinstance(record, dict):
                records.append(record)

    return records

# In-memory agent registry: agent_name -> last-seen info.
# A student/demo-scale platform doesn't need a DB table for this; it resets
# on restart, which is fine since agents re-announce themselves on every
# heartbeat and every ingest call.
AGENT_REGISTRY: Dict[str, dict] = {}
AGENT_OFFLINE_AFTER_SECONDS = 90


@router.post("/ingest", response_model=StreamIngestResponse, status_code=status.HTTP_201_CREATED)
async def ingest_stream_events(
    payload: StreamIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(verify_api_key),
):
    records = extract_structured_records(payload.source, payload.events)
    normalizer = Normalizer()
    normalized = normalizer.normalize(records, source=payload.source)

    created_incidents = []
    skipped = 0

    for incident_data in normalized:
        try:
            incident = Incident(
                uploaded_by=current_user.id,
                incident_id=incident_data.get("incident_id") or str(uuid.uuid4()),
                title=incident_data.get("title", "Unnamed Incident"),
                description=incident_data.get("description", ""),
                severity=incident_data.get("severity", "medium"),
                status=incident_data.get("status", "open"),
                attack_category=incident_data.get("attack_category", "Other"),
                source_ip=incident_data.get("source_ip"),
                destination_ip=incident_data.get("destination_ip"),
                destination_port=incident_data.get("destination_port"),
                affected_host=incident_data.get("affected_host") or payload.hostname,
                affected_user=incident_data.get("affected_user"),
                source_tool=f"realtime-agent:{payload.agent_name}",
                mitre_tactic=incident_data.get("mitre_tactic"),
                mitre_technique=incident_data.get("mitre_technique"),
                mitre_technique_id=incident_data.get("mitre_technique_id"),
                detected_at=incident_data.get("detected_at") or datetime.utcnow(),
                false_positive=incident_data.get("false_positive", False),
                raw_data=json.dumps(incident_data.get("raw", {})),
                created_at=datetime.utcnow(),
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)
            created_incidents.append(incident)
        except Exception as e:
            logger.warning(f"Skipped streamed event from agent={payload.agent_name}: {e}")
            db.rollback()
            skipped += 1

    rules_fired = []
    for incident in created_incidents:
        fired = rule_engine.evaluate_and_apply(db, incident)
        if fired:
            rules_fired.append(fired)

    AGENT_REGISTRY[payload.agent_name] = {
        "hostname": payload.hostname,
        "last_seen": datetime.utcnow(),
        "status": "online",
        "events_last_batch": len(payload.events),
    }

    for incident in created_incidents:
        await manager.broadcast({
            "type": "new_incident",
            "incident_id": incident.incident_id,
            "title": incident.title,
            "severity": incident.severity,
            "source_ip": incident.source_ip,
            "affected_host": incident.affected_host,
            "agent_name": payload.agent_name,
            "detected_at": incident.detected_at.isoformat() if incident.detected_at else None,
        })

    logger.info(
        f"Agent '{payload.agent_name}' streamed {len(payload.events)} events -> "
        f"{len(created_incidents)} incidents created, {skipped} skipped, rules fired: {rules_fired}"
    )

    return StreamIngestResponse(
        success=True,
        incidents_created=len(created_incidents),
        incidents_skipped=skipped,
        rules_fired=rules_fired,
    )


@router.post("/agents/heartbeat")
def agent_heartbeat(
    payload: AgentHeartbeat,
    current_user: User = Depends(verify_api_key),
):
    AGENT_REGISTRY[payload.agent_name] = {
        "hostname": payload.hostname,
        "last_seen": datetime.utcnow(),
        "status": payload.status,
        "events_last_batch": AGENT_REGISTRY.get(payload.agent_name, {}).get("events_last_batch", 0),
    }
    return {"success": True, "agent_name": payload.agent_name, "acknowledged_at": datetime.utcnow().isoformat()}


@router.get("/agents")
def list_agents(current_user: User = Depends(verify_api_key)):
    now = datetime.utcnow()
    agents = []
    for name, info in AGENT_REGISTRY.items():
        last_seen = info["last_seen"]
        is_online = (now - last_seen).total_seconds() < AGENT_OFFLINE_AFTER_SECONDS
        agents.append({
            "agent_name": name,
            "hostname": info.get("hostname"),
            "status": "online" if is_online else "offline",
            "last_seen": last_seen.isoformat(),
            "events_last_batch": info.get("events_last_batch", 0),
        })
    return {"total": len(agents), "agents": agents}


@router.websocket("/live")
async def live_incident_feed(websocket: WebSocket, token: str = Query(...)):
    payload = verify_token(token, token_type="access")
    if not payload:
        await websocket.close(code=4401)
        return

    await manager.connect(websocket)
    try:
        while True:
            
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
    except Exception as e:
        logger.warning(f"Live feed connection dropped: {e}")
        await manager.disconnect(websocket)