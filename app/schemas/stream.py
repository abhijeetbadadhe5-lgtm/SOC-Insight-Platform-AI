from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional


class StreamEvent(BaseModel):
    raw: Dict[str, Any] = Field(..., description="One raw log line/event as key-value pairs")


class StreamIngestRequest(BaseModel):
    agent_name: str = Field(..., max_length=128, description="Identifier the agent registered with, e.g. hostname")
    source: str = Field(default="realtime-agent", max_length=64, description="Log source type: wazuh, syslog, json, generic")
    hostname: Optional[str] = Field(default=None, max_length=256)
    events: List[Dict[str, Any]] = Field(..., min_length=1, max_length=500)


class StreamIngestResponse(BaseModel):
    success: bool
    incidents_created: int
    incidents_skipped: int
    rules_fired: List[str]


class AgentHeartbeat(BaseModel):
    agent_name: str = Field(..., max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=256)
    status: str = Field(default="online", max_length=32)