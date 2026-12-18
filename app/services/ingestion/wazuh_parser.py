from pathlib import Path
from typing import List, Dict, Any
import json
import logging
from datetime import datetime

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.wazuh")


class WazuhParser(BaseParser):

    WAZUH_LEVEL_MAP = {
        0: "info", 1: "info", 2: "info", 3: "info",
        4: "low", 5: "low", 6: "low", 7: "medium",
        8: "medium", 9: "medium", 10: "medium",
        11: "high", 12: "high", 13: "high",
        14: "critical", 15: "critical",
    }

    def _wazuh_level_to_severity(self, level: Any) -> str:
        try:
            lvl = int(level)
            return self.WAZUH_LEVEL_MAP.get(lvl, "medium")
        except (TypeError, ValueError):
            return self.normalize_severity(str(level))

    def _parse_timestamp(self, value: str) -> datetime:
        if not value:
            return None
        formats = [
            "%Y-%m-%dT%H:%M:%S.%f+0000", "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                return datetime.strptime(str(value)[:26], fmt)
            except ValueError:
                continue
        return None

    def _extract_mitre(self, rule: Dict) -> Dict:
        mitre = rule.get("mitre", {})
        tactics = mitre.get("tactic", [])
        techniques = mitre.get("technique", [])
        ids = mitre.get("id", [])
        return {
            "mitre_tactic": tactics[0] if tactics else None,
            "mitre_technique": techniques[0] if techniques else None,
            "mitre_technique_id": ids[0] if ids else None,
        }

    def _parse_alert(self, alert: Dict) -> Dict:
        rule = alert.get("rule", {})
        agent = alert.get("agent", {})
        data = alert.get("data", {})
        network = data.get("network", {})
        syscheck = alert.get("syscheck", {})

        rule_level = rule.get("level", 0)
        severity = self._wazuh_level_to_severity(rule_level)

        title = rule.get("description") or alert.get("full_log", "Wazuh Alert")[:256]
        description = alert.get("full_log") or title

        ts_raw = alert.get("timestamp") or alert.get("@timestamp")
        detected_at = self._parse_timestamp(ts_raw)

        agent_ip = agent.get("ip")
        src_ip = (
            data.get("srcip") or
            network.get("srcip") or
            data.get("src_ip") or
            alert.get("src_ip")
        )
        dst_ip = (
            data.get("dstip") or
            network.get("dstip") or
            data.get("dst_ip")
        )
        affected_host = agent.get("name") or agent.get("hostname")
        affected_user = (
            data.get("dstuser") or
            data.get("srcuser") or
            data.get("win", {}).get("eventdata", {}).get("targetUserName") if isinstance(data.get("win"), dict) else None
        )

        category_text = f"{title} {rule.get('groups', [])}"
        attack_category = self.detect_attack_category(category_text)

        mitre_info = self._extract_mitre(rule)

        rule_id = str(rule.get("id", ""))
        rule_name = rule.get("description", "")

        source_ip_final = src_ip or agent_ip

        return {
            "title": self.safe_str(title),
            "description": self.safe_str(description),
            "severity": severity,
            "status": "open",
            "attack_category": attack_category,
            "source_ip": self.safe_str(source_ip_final, 64) if source_ip_final else None,
            "destination_ip": self.safe_str(dst_ip, 64) if dst_ip else None,
            "affected_host": self.safe_str(affected_host, 256) if affected_host else None,
            "affected_user": self.safe_str(affected_user, 256) if affected_user else None,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "mitre_tactic": mitre_info["mitre_tactic"],
            "mitre_technique": mitre_info["mitre_technique"],
            "mitre_technique_id": mitre_info["mitre_technique_id"],
            "detected_at": detected_at,
            "source_tool": "wazuh",
            "false_positive": False,
            "raw": alert,
        }

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing Wazuh alerts file: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read().strip()
        except Exception as e:
            logger.error(f"Failed to read Wazuh file: {e}")
            return []

        alerts = []
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                alerts = data
            elif isinstance(data, dict):
                alerts = data.get("alerts", data.get("data", data.get("hits", [data])))
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        alerts.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

        results = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            if "_source" in alert:
                alert = alert["_source"]
            try:
                results.append(self._parse_alert(alert))
            except Exception as e:
                logger.warning(f"Failed to parse Wazuh alert: {e}")

        logger.info(f"Wazuh parser extracted {len(results)} alerts from {file_path.name}")
        return results