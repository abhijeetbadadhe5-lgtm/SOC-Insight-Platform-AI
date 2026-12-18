from typing import List, Dict, Any, Optional
import uuid
import re
import logging
from datetime import datetime

logger = logging.getLogger("soc_insight_ai.ingestion.normalizer")


class Normalizer:

    VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
    VALID_STATUSES = {"open", "in_progress", "resolved", "closed", "false_positive"}

    IP_PATTERN = re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
    )
    PRIVATE_IP_RANGES = [
        re.compile(r"^10\."),
        re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
        re.compile(r"^192\.168\."),
        re.compile(r"^127\."),
        re.compile(r"^0\."),
        re.compile(r"^::1$"),
        re.compile(r"^fc00:"),
        re.compile(r"^fe80:"),
    ]

    MITRE_TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")
    MITRE_TACTIC_ID_PATTERN = re.compile(r"^TA\d{4}$")

    VALID_MITRE_TACTICS = {
        "Reconnaissance", "Resource Development", "Initial Access", "Execution",
        "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact",
    }

    TACTIC_ALIAS_MAP = {
        "recon": "Reconnaissance",
        "resource-development": "Resource Development",
        "initial-access": "Initial Access",
        "execution": "Execution",
        "persistence": "Persistence",
        "privilege-escalation": "Privilege Escalation",
        "defense-evasion": "Defense Evasion",
        "credential-access": "Credential Access",
        "discovery": "Discovery",
        "lateral-movement": "Lateral Movement",
        "collection": "Collection",
        "command-and-control": "Command and Control",
        "c2": "Command and Control",
        "exfiltration": "Exfiltration",
        "impact": "Impact",
    }

    def _validate_ip(self, ip: Optional[str]) -> Optional[str]:
        if not ip:
            return None
        ip = str(ip).strip()
        if self.IP_PATTERN.match(ip):
            return ip
        if re.match(r"^[0-9a-fA-F:]+$", ip) and ":" in ip:
            return ip
        return None

    def _is_private_ip(self, ip: Optional[str]) -> bool:
        if not ip:
            return False
        return any(pattern.match(ip) for pattern in self.PRIVATE_IP_RANGES)

    def _normalize_severity(self, value: Optional[str]) -> str:
        if not value:
            return "medium"
        normalized = str(value).strip().lower()
        if normalized in self.VALID_SEVERITIES:
            return normalized
        return "medium"

    def _normalize_status(self, value: Optional[str]) -> str:
        if not value:
            return "open"
        normalized = str(value).strip().lower()
        if normalized in self.VALID_STATUSES:
            return normalized
        return "open"

    def _normalize_mitre_tactic(self, tactic: Optional[str]) -> Optional[str]:
        if not tactic:
            return None
        tactic_stripped = str(tactic).strip()
        if tactic_stripped in self.VALID_MITRE_TACTICS:
            return tactic_stripped
        alias_key = tactic_stripped.lower().replace(" ", "-")
        if alias_key in self.TACTIC_ALIAS_MAP:
            return self.TACTIC_ALIAS_MAP[alias_key]
        for valid_tactic in self.VALID_MITRE_TACTICS:
            if tactic_stripped.lower() in valid_tactic.lower():
                return valid_tactic
        return tactic_stripped if len(tactic_stripped) < 128 else None

    def _normalize_technique_id(self, technique_id: Optional[str]) -> Optional[str]:
        if not technique_id:
            return None
        tid = str(technique_id).strip().upper()
        if not tid.startswith("T"):
            tid = f"T{tid}"
        if self.MITRE_TECHNIQUE_ID_PATTERN.match(tid):
            return tid
        return None

    def _normalize_title(self, title: Optional[str], fallback_idx: int) -> str:
        if not title or str(title).strip() in ["", "nan", "None", "null"]:
            return f"Security Incident #{fallback_idx}"
        cleaned = str(title).strip()
        cleaned = re.sub(r"\s+", " ", cleaned)
        return cleaned[:512]

    def _normalize_timestamp(self, value: Any) -> Optional[datetime]:
        if value is None:
            return None
        if isinstance(value, datetime):
            if value.year < 2000 or value.year > 2100:
                return None
            try:
                return value.replace(tzinfo=None)
            except (ValueError, OverflowError):
                return value
        return None

    def _calculate_mttd(self, detected_at: Optional[datetime], responded_at: Optional[datetime]) -> Optional[float]:
        if not detected_at or not responded_at:
            return None
        diff = (responded_at - detected_at).total_seconds() / 3600
        if diff < 0 or diff > 8760:
            return None
        return round(diff, 4)

    def _calculate_mttr(self, detected_at: Optional[datetime], resolved_at: Optional[datetime]) -> Optional[float]:
        if not detected_at or not resolved_at:
            return None
        diff = (resolved_at - detected_at).total_seconds() / 3600
        if diff < 0 or diff > 8760:
            return None
        return round(diff, 4)

    def _calculate_priority(self, severity: str, false_positive: bool) -> int:
        if false_positive:
            return 5
        return {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}.get(severity, 3)

    def _clean_string(self, value: Any, max_len: int = 256) -> Optional[str]:
        if value is None:
            return None
        cleaned = str(value).strip()
        if cleaned.lower() in ["", "nan", "none", "null", "n/a", "-", "unknown"]:
            return None
        return cleaned[:max_len]

    def normalize(self, records: List[Dict[str, Any]], source: str = "unknown") -> List[Dict[str, Any]]:
        normalized = []
        seen_ids = set()

        for idx, record in enumerate(records):
            if not isinstance(record, dict):
                continue

            try:
                incident_id = record.get("incident_id")
                if not incident_id or incident_id in seen_ids:
                    incident_id = str(uuid.uuid4())
                seen_ids.add(incident_id)

                severity = self._normalize_severity(record.get("severity"))
                status = self._normalize_status(record.get("status"))
                title = self._normalize_title(record.get("title"), idx + 1)
                description = self._clean_string(record.get("description"), 4096) or title

                src_ip = self._validate_ip(record.get("source_ip"))
                dst_ip = self._validate_ip(record.get("destination_ip"))

                detected_at = self._normalize_timestamp(record.get("detected_at"))
                responded_at = self._normalize_timestamp(record.get("responded_at"))
                resolved_at = self._normalize_timestamp(record.get("resolved_at"))

                if responded_at and detected_at and responded_at < detected_at:
                    responded_at = None
                if resolved_at and detected_at and resolved_at < detected_at:
                    resolved_at = None

                mttd_hours = self._calculate_mttd(detected_at, responded_at)
                mttr_hours = self._calculate_mttr(detected_at, resolved_at)

                mitre_tactic = self._normalize_mitre_tactic(record.get("mitre_tactic"))
                mitre_technique_id = self._normalize_technique_id(record.get("mitre_technique_id"))
                mitre_technique = self._clean_string(record.get("mitre_technique"), 256)

                false_positive = bool(record.get("false_positive", False))
                priority = self._calculate_priority(severity, false_positive)

                attack_category = self._clean_string(record.get("attack_category"), 128) or "Other"
                source_tool = self._clean_string(record.get("source_tool"), 128) or source

                normalized_record = {
                    "incident_id": incident_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "status": status,
                    "priority": priority,
                    "attack_category": attack_category,
                    "attack_subcategory": self._clean_string(record.get("attack_subcategory"), 128),
                    "attack_vector": self._clean_string(record.get("attack_vector"), 64),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": self._safe_port(record.get("source_port")),
                    "destination_port": self._safe_port(record.get("destination_port")),
                    "protocol": self._clean_string(record.get("protocol"), 16),
                    "affected_host": self._clean_string(record.get("affected_host"), 256),
                    "affected_user": self._clean_string(record.get("affected_user"), 256),
                    "affected_asset": self._clean_string(record.get("affected_asset"), 256),
                    "network_segment": self._clean_string(record.get("network_segment"), 128),
                    "geo_country": self._clean_string(record.get("geo_country"), 64),
                    "geo_city": self._clean_string(record.get("geo_city"), 64),
                    "source_tool": source_tool,
                    "source_log_id": self._clean_string(record.get("source_log_id"), 256),
                    "source_event_id": self._clean_string(record.get("source_event_id"), 128),
                    "rule_id": self._clean_string(record.get("rule_id"), 128),
                    "rule_name": self._clean_string(record.get("rule_name"), 256),
                    "mitre_tactic": mitre_tactic,
                    "mitre_technique": mitre_technique,
                    "mitre_technique_id": mitre_technique_id,
                    "detected_at": detected_at,
                    "responded_at": responded_at,
                    "resolved_at": resolved_at,
                    "mttd_hours": mttd_hours,
                    "mttr_hours": mttr_hours,
                    "assigned_analyst": self._clean_string(record.get("assigned_analyst"), 128),
                    "assigned_team": self._clean_string(record.get("assigned_team"), 128),
                    "false_positive": false_positive,
                    "true_positive": not false_positive,
                    "escalated": bool(record.get("escalated", False)),
                    "requires_patching": bool(record.get("requires_patching", False)),
                    "data_breach": bool(record.get("data_breach", False)),
                    "risk_score": self._safe_float_range(record.get("risk_score"), 0.0, 10.0),
                    "confidence_score": self._safe_float_range(record.get("confidence_score"), 0.0, 100.0),
                    "cve_ids": self._clean_string(record.get("cve_ids"), 512),
                    "tags": self._clean_string(record.get("tags"), 512),
                    "raw": record.get("raw", {}),
                }

                normalized.append(normalized_record)

            except Exception as e:
                logger.warning(f"Failed to normalize record {idx}: {e}")
                continue

        logger.info(f"Normalized {len(normalized)}/{len(records)} records from source='{source}'")
        return normalized

    def _safe_port(self, value: Any) -> Optional[int]:
        try:
            port = int(str(value).strip())
            if 0 <= port <= 65535:
                return port
        except (TypeError, ValueError):
            pass
        return None

    def _safe_float_range(self, value: Any, min_val: float, max_val: float) -> Optional[float]:
        try:
            f = float(str(value).strip())
            if min_val <= f <= max_val:
                return round(f, 4)
        except (TypeError, ValueError):
            pass
        return None

    def deduplicate(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        unique = []
        for record in records:
            key = (
                record.get("title", ""),
                record.get("source_ip", ""),
                record.get("affected_host", ""),
                str(record.get("detected_at", "")),
                record.get("severity", ""),
            )
            if key not in seen:
                seen.add(key)
                unique.append(record)
        removed = len(records) - len(unique)
        if removed > 0:
            logger.info(f"Deduplication removed {removed} duplicate records")
        return unique

    def enrich_geo(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        for record in records:
            src_ip = record.get("source_ip")
            if src_ip and not self._is_private_ip(src_ip) and not record.get("geo_country"):
                record["geo_country"] = "Unknown"
                record["geo_city"] = "Unknown"
        return records