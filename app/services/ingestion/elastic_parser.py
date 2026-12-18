from pathlib import Path
from typing import List, Dict, Any
import json
import logging
from datetime import datetime

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.elastic")


class ElasticParser(BaseParser):

    ECS_SEVERITY_MAP = {
        "unknown": "info", "informational": "info", "low": "low",
        "medium": "medium", "high": "high", "critical": "critical",
    }

    def _parse_timestamp(self, value: Any) -> datetime:
        if not value:
            return None
        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f+00:00", "%Y-%m-%dT%H:%M:%S+00:00",
            "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f",
        ]
        str_val = str(value).strip()
        for fmt in formats:
            try:
                return datetime.strptime(str_val[:26], fmt)
            except ValueError:
                continue
        return None

    def _get(self, obj: Dict, *keys) -> Any:
        for key in keys:
            if "." in key:
                parts = key.split(".")
                curr = obj
                for part in parts:
                    if isinstance(curr, dict):
                        curr = curr.get(part)
                    else:
                        curr = None
                        break
                if curr is not None:
                    return curr
            else:
                val = obj.get(key)
                if val is not None:
                    return val
        return None

    def _parse_ecs_event(self, source: Dict) -> Dict:
        event = source.get("event", {}) or {}
        rule = source.get("rule", {}) or {}
        agent = source.get("agent", {}) or {}
        host = source.get("host", {}) or {}
        network = source.get("network", {}) or {}
        source_field = source.get("source", {}) or {}
        destination_field = source.get("destination", {}) or {}
        user = source.get("user", {}) or {}
        threat = source.get("threat", {}) or {}
        kibana_alert = source.get("kibana.alert", {}) or {}

        title = (
            self._get(source, "kibana.alert.rule.name", "rule.name", "event.action",
                      "signal.rule.name", "message", "log.original") or
            "Elastic Security Alert"
        )

        severity_raw = (
            self._get(source, "kibana.alert.severity", "signal.rule.severity",
                      "event.severity", "rule.severity", "log.level") or "medium"
        )
        if str(severity_raw).isdigit():
            severity = self.normalize_severity(str(severity_raw))
        else:
            severity = self.ECS_SEVERITY_MAP.get(str(severity_raw).lower(), self.normalize_severity(str(severity_raw)))

        ts_raw = (
            self._get(source, "@timestamp", "event.created", "event.start",
                      "kibana.alert.start", "timestamp") or
            source.get("@timestamp")
        )
        detected_at = self._parse_timestamp(ts_raw)

        src_ip = self._get(source, "source.ip", "network.src_ip", "client.ip") or source_field.get("ip")
        dst_ip = self._get(source, "destination.ip", "network.dest_ip", "server.ip") or destination_field.get("ip")
        affected_host = self._get(source, "host.name", "host.hostname", "agent.name") or host.get("name")
        affected_user = self._get(source, "user.name", "user.id", "winlog.event_data.SubjectUserName") or user.get("name")

        mitre_tactic = self._get(source, "threat.tactic.name", "rule.threat.tactic.name")
        mitre_technique = self._get(source, "threat.technique.name", "rule.threat.technique.name")
        mitre_technique_id = self._get(source, "threat.technique.id", "rule.threat.technique.id")

        if isinstance(mitre_tactic, list):
            mitre_tactic = mitre_tactic[0] if mitre_tactic else None
        if isinstance(mitre_technique, list):
            mitre_technique = mitre_technique[0] if mitre_technique else None
        if isinstance(mitre_technique_id, list):
            mitre_technique_id = mitre_technique_id[0] if mitre_technique_id else None

        rule_id = str(self._get(source, "rule.id", "kibana.alert.rule.uuid") or "")
        rule_name = str(self._get(source, "rule.name", "kibana.alert.rule.name") or "")

        category_text = f"{title} {event.get('category', '')} {event.get('type', '')}"
        attack_category = self.detect_attack_category(category_text)

        return {
            "title": self.safe_str(title),
            "description": self.safe_str(self._get(source, "message", "rule.description") or title),
            "severity": severity,
            "status": "open",
            "attack_category": attack_category,
            "source_ip": self.safe_str(src_ip, 64) if src_ip else None,
            "destination_ip": self.safe_str(dst_ip, 64) if dst_ip else None,
            "affected_host": self.safe_str(affected_host, 256) if affected_host else None,
            "affected_user": self.safe_str(affected_user, 256) if affected_user else None,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "mitre_tactic": self.safe_str(mitre_tactic, 128) if mitre_tactic else None,
            "mitre_technique": self.safe_str(mitre_technique, 256) if mitre_technique else None,
            "mitre_technique_id": self.safe_str(mitre_technique_id, 16) if mitre_technique_id else None,
            "detected_at": detected_at,
            "source_tool": "elasticsearch",
            "false_positive": False,
            "raw": source,
        }

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing Elasticsearch/ECS file: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read().strip()
        except Exception as e:
            logger.error(f"Failed to read Elastic file: {e}")
            return []

        sources = []
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        sources.append(item.get("_source", item))
            elif isinstance(data, dict):
                hits = self._get(data, "hits.hits")
                if hits and isinstance(hits, list):
                    sources = [h.get("_source", h) for h in hits if isinstance(h, dict)]
                else:
                    for key in ["alerts", "events", "results", "data", "records"]:
                        if key in data and isinstance(data[key], list):
                            sources = data[key]
                            break
                    if not sources:
                        sources = [data]
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        obj = json.loads(line)
                        sources.append(obj.get("_source", obj))
                    except json.JSONDecodeError:
                        continue

        results = []
        for source in sources:
            if not isinstance(source, dict):
                continue
            try:
                results.append(self._parse_ecs_event(source))
            except Exception as e:
                logger.warning(f"Failed to parse Elastic record: {e}")

        logger.info(f"Elastic parser extracted {len(results)} events from {file_path.name}")
        return results