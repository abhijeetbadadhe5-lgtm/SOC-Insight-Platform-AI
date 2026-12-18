from pathlib import Path
from typing import List, Dict, Any
import csv
import json
import logging
from datetime import datetime
import io

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.splunk")


class SplunkParser(BaseParser):

    SPLUNK_SEVERITY_FIELD = ["severity", "urgency", "risk_score", "priority", "alert_level"]
    SPLUNK_URGENCY_MAP = {
        "informational": "info", "low": "low", "medium": "medium",
        "high": "high", "critical": "critical",
    }
    SPLUNK_TIME_FIELDS = ["_time", "timestamp", "time", "event_time", "indextime"]
    SPLUNK_TITLE_FIELDS = ["alert_name", "source", "sourcetype", "name", "title", "description", "message", "_raw"]
    SPLUNK_HOST_FIELDS = ["host", "dest", "dest_host", "affected_host", "hostname"]
    SPLUNK_USER_FIELDS = ["user", "src_user", "dest_user", "username", "account"]
    SPLUNK_SRC_IP_FIELDS = ["src", "src_ip", "source_ip", "attacker_ip", "client_ip"]
    SPLUNK_DEST_IP_FIELDS = ["dest", "dest_ip", "destination_ip", "target_ip"]
    SPLUNK_CATEGORY_FIELDS = ["category", "type", "event_type", "alert_type", "threat_category"]
    SPLUNK_MITRE_FIELDS = {
        "tactic": ["mitre_tactic", "kill_chain_phase", "attack_tactic"],
        "technique": ["mitre_technique", "attack_technique", "technique_name"],
        "technique_id": ["mitre_technique_id", "technique_id", "attack_id"],
    }

    def _parse_timestamp(self, value: Any) -> datetime:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            try:
                return datetime.utcfromtimestamp(float(value))
            except (ValueError, OSError, OverflowError):
                return None
        str_val = str(value).strip()
        formats = [
            "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
            "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S",
            "%m/%d/%Y %I:%M:%S %p",
        ]
        for fmt in formats:
            try:
                dt = datetime.strptime(str_val[:25], fmt)
                return dt.replace(tzinfo=None)
            except ValueError:
                continue
        return None

    def _find_field(self, row: Dict, candidates: List[str]) -> Any:
        row_lower = {k.lower(): v for k, v in row.items()}
        for candidate in candidates:
            val = row_lower.get(candidate.lower())
            if val is not None and str(val).strip():
                return str(val).strip()
        return None

    def _parse_severity_splunk(self, row: Dict) -> str:
        urgency = self._find_field(row, ["urgency"])
        if urgency:
            return self.SPLUNK_URGENCY_MAP.get(urgency.lower(), "medium")
        risk_score_raw = self._find_field(row, ["risk_score"])
        if risk_score_raw:
            try:
                score = float(risk_score_raw)
                if score >= 80:
                    return "critical"
                elif score >= 60:
                    return "high"
                elif score >= 40:
                    return "medium"
                else:
                    return "low"
            except ValueError:
                pass
        severity_raw = self._find_field(row, self.SPLUNK_SEVERITY_FIELD)
        return self.normalize_severity(severity_raw or "medium")

    def _parse_row(self, row: Dict) -> Dict:
        title_raw = self._find_field(row, self.SPLUNK_TITLE_FIELDS) or "Splunk Alert"
        if len(title_raw) > 256:
            title_raw = title_raw[:256]

        severity = self._parse_severity_splunk(row)
        status_raw = self._find_field(row, ["status", "state", "resolution"]) or "open"
        status = self.normalize_status(status_raw)

        category_raw = self._find_field(row, self.SPLUNK_CATEGORY_FIELDS) or ""
        attack_category = self.detect_attack_category(category_raw or title_raw)

        ts_raw = self._find_field(row, self.SPLUNK_TIME_FIELDS)
        detected_at = self._parse_timestamp(ts_raw)

        src_ip = self._find_field(row, self.SPLUNK_SRC_IP_FIELDS)
        dst_ip = self._find_field(row, self.SPLUNK_DEST_IP_FIELDS)
        host = self._find_field(row, self.SPLUNK_HOST_FIELDS)
        user = self._find_field(row, self.SPLUNK_USER_FIELDS)

        mitre_tactic = self._find_field(row, self.SPLUNK_MITRE_FIELDS["tactic"])
        mitre_technique = self._find_field(row, self.SPLUNK_MITRE_FIELDS["technique"])
        mitre_technique_id = self._find_field(row, self.SPLUNK_MITRE_FIELDS["technique_id"])

        rule_id = self._find_field(row, ["rule_id", "savedsearch_id", "search_name"])
        rule_name = self._find_field(row, ["rule_name", "alert_name", "search_name", "name"])

        return {
            "title": title_raw,
            "description": title_raw,
            "severity": severity,
            "status": status,
            "attack_category": attack_category,
            "source_ip": self.safe_str(src_ip, 64) if src_ip else None,
            "destination_ip": self.safe_str(dst_ip, 64) if dst_ip else None,
            "affected_host": self.safe_str(host, 256) if host else None,
            "affected_user": self.safe_str(user, 256) if user else None,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "mitre_tactic": self.safe_str(mitre_tactic, 128) if mitre_tactic else None,
            "mitre_technique": self.safe_str(mitre_technique, 256) if mitre_technique else None,
            "mitre_technique_id": self.safe_str(mitre_technique_id, 16) if mitre_technique_id else None,
            "detected_at": detected_at,
            "source_tool": "splunk",
            "false_positive": False,
            "raw": row,
        }

    def _try_csv(self, raw: str) -> List[Dict]:
        try:
            reader = csv.DictReader(io.StringIO(raw))
            rows = list(reader)
            if rows and len(rows[0]) > 1:
                return rows
        except csv.Error:
            pass
        return []

    def _try_json(self, raw: str) -> List[Dict]:
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return data
            elif isinstance(data, dict):
                for key in ["results", "events", "alerts", "hits", "data"]:
                    if key in data and isinstance(data[key], list):
                        return data[key]
                return [data]
        except json.JSONDecodeError:
            pass
        records = []
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return records

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing Splunk export file: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read().strip()
        except Exception as e:
            logger.error(f"Failed to read Splunk file: {e}")
            return []

        rows = []
        if file_path.suffix.lower() == ".csv" or raw.startswith('"') or "," in raw.splitlines()[0][:200]:
            rows = self._try_csv(raw)

        if not rows:
            rows = self._try_json(raw)

        if not rows:
            rows = self._try_csv(raw)

        results = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                results.append(self._parse_row(row))
            except Exception as e:
                logger.warning(f"Failed to parse Splunk row: {e}")

        logger.info(f"Splunk parser extracted {len(results)} events from {file_path.name}")
        return results