from pathlib import Path
from typing import List, Dict, Any
import json
import logging
from datetime import datetime

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.json")


class JSONParser(BaseParser):

    TIMESTAMP_FIELDS = [
        "timestamp", "@timestamp", "time", "datetime", "date", "created_at",
        "event_time", "detected_at", "alert_time", "occurred_at", "start_time",
    ]
    SEVERITY_FIELDS = [
        "severity", "level", "priority", "risk_level", "alert_severity",
        "threat_level", "sev", "rule.level", "log.level",
    ]
    TITLE_FIELDS = [
        "title", "name", "alert_name", "message", "description", "summary",
        "event_type", "event.action", "rule.name", "rule.description",
    ]
    SOURCE_IP_FIELDS = [
        "source_ip", "src_ip", "source.ip", "network.source_ip",
        "attacker_ip", "client_ip", "remote_ip", "src",
    ]
    DEST_IP_FIELDS = [
        "destination_ip", "dest_ip", "destination.ip", "network.dest_ip",
        "target_ip", "server_ip", "dst_ip", "dst",
    ]
    HOST_FIELDS = [
        "host", "hostname", "affected_host", "agent.hostname", "host.name",
        "machine", "computer", "endpoint", "device_name",
    ]
    USER_FIELDS = [
        "user", "username", "affected_user", "user.name", "account",
        "actor", "subject_user", "winlog.event_data.SubjectUserName",
    ]
    STATUS_FIELDS = ["status", "state", "resolution", "disposition", "incident_status"]
    CATEGORY_FIELDS = [
        "category", "type", "attack_type", "threat_type", "event_category",
        "classification", "class", "alert_type",
    ]
    MITRE_FIELDS = {
        "tactic": ["mitre_tactic", "tactic", "kill_chain_phase", "rule.mitre.tactic"],
        "technique": ["mitre_technique", "technique", "rule.mitre.technique"],
        "technique_id": ["mitre_technique_id", "technique_id", "mitre_id", "rule.mitre.id"],
    }

    def _get_nested(self, obj: Dict, key: str) -> Any:
        if "." in key:
            parts = key.split(".", 1)
            if isinstance(obj, dict) and parts[0] in obj:
                return self._get_nested(obj[parts[0]], parts[1])
            return None
        return obj.get(key) if isinstance(obj, dict) else None

    def _find_field(self, obj: Dict, candidates: List[str]) -> Any:
        for candidate in candidates:
            val = self._get_nested(obj, candidate)
            if val is not None:
                return val
        return None

    def _parse_timestamp(self, value: Any) -> datetime:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            try:
                if value > 1e12:
                    return datetime.utcfromtimestamp(value / 1000)
                return datetime.utcfromtimestamp(value)
            except (ValueError, OSError, OverflowError):
                return None
        str_val = str(value).strip()
        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S",
        ]
        for fmt in formats:
            try:
                return datetime.strptime(str_val[:26], fmt)
            except ValueError:
                continue
        return None

    def _flatten_record(self, obj: Dict, prefix: str = "", result: Dict = None) -> Dict:
        if result is None:
            result = {}
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                self._flatten_record(v, full_key, result)
            elif isinstance(v, list):
                result[full_key] = ", ".join(str(i) for i in v) if v else ""
            else:
                result[full_key] = v
        return result

    def _parse_single(self, record: Dict) -> Dict:
        flat = self._flatten_record(record)

        title = self._find_field(flat, self.TITLE_FIELDS) or "Security Event"
        severity_raw = self._find_field(flat, self.SEVERITY_FIELDS) or "medium"
        severity = self.normalize_severity(str(severity_raw))
        status_raw = self._find_field(flat, self.STATUS_FIELDS) or "open"
        status = self.normalize_status(str(status_raw))

        category_raw = str(self._find_field(flat, self.CATEGORY_FIELDS) or "")
        attack_category = self.detect_attack_category(category_raw or str(title))

        ts_raw = self._find_field(flat, self.TIMESTAMP_FIELDS)
        detected_at = self._parse_timestamp(ts_raw)

        src_ip = self._find_field(flat, self.SOURCE_IP_FIELDS)
        dst_ip = self._find_field(flat, self.DEST_IP_FIELDS)
        host = self._find_field(flat, self.HOST_FIELDS)
        user = self._find_field(flat, self.USER_FIELDS)

        mitre_tactic = self._find_field(flat, self.MITRE_FIELDS["tactic"])
        mitre_technique = self._find_field(flat, self.MITRE_FIELDS["technique"])
        mitre_technique_id = self._find_field(flat, self.MITRE_FIELDS["technique_id"])

        return {
            "title": self.safe_str(title),
            "description": self.safe_str(title),
            "severity": severity,
            "status": status,
            "attack_category": attack_category,
            "source_ip": self.safe_str(src_ip, 64) if src_ip else None,
            "destination_ip": self.safe_str(dst_ip, 64) if dst_ip else None,
            "affected_host": self.safe_str(host, 256) if host else None,
            "affected_user": self.safe_str(user, 256) if user else None,
            "mitre_tactic": self.safe_str(mitre_tactic, 128) if mitre_tactic else None,
            "mitre_technique": self.safe_str(mitre_technique, 256) if mitre_technique else None,
            "mitre_technique_id": self.safe_str(mitre_technique_id, 16) if mitre_technique_id else None,
            "detected_at": detected_at,
            "source_tool": "json_import",
            "false_positive": False,
            "raw": record,
        }

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing JSON file: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read().strip()
        except Exception as e:
            logger.error(f"Failed to read JSON file: {e}")
            return []

        records = []
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                records = data
            elif isinstance(data, dict):
                for key in ["hits", "events", "results", "incidents", "alerts", "data", "records"]:
                    if key in data and isinstance(data[key], list):
                        inner = data[key]
                        if inner and isinstance(inner[0], dict) and "_source" in inner[0]:
                            records = [item["_source"] for item in inner]
                        else:
                            records = inner
                        break
                if not records:
                    records = [data]
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

        results = []
        for record in records:
            if isinstance(record, dict):
                try:
                    results.append(self._parse_single(record))
                except Exception as e:
                    logger.warning(f"Failed to parse record: {e}")
                    continue

        logger.info(f"JSON parser extracted {len(results)} records from {file_path.name}")
        return results