from typing import List, Dict, Any, Optional
from collections import Counter
import re
import logging

from app.services.mitre.technique_lookup import TechniqueLookup
from app.services.mitre.tactic_categorizer import TacticCategorizer

logger = logging.getLogger("soc_insight_ai.mitre.attack_mapper")


class AttackMapper:

    CATEGORY_TO_TECHNIQUES = {
        "Malware": ["T1059", "T1204", "T1027", "T1055", "T1486"],
        "Ransomware": ["T1486", "T1490", "T1485", "T1059.001", "T1027"],
        "Phishing": ["T1566", "T1566.001", "T1566.002", "T1204"],
        "Brute Force": ["T1110", "T1110.001", "T1110.003", "T1078"],
        "DDoS": ["T1498"],
        "SQL Injection": ["T1190"],
        "XSS": ["T1190"],
        "Privilege Escalation": ["T1068", "T1055", "T1548", "T1134"],
        "Lateral Movement": ["T1021", "T1021.001", "T1021.002", "T1570", "T1550", "T1550.002"],
        "Command & Control": ["T1071", "T1071.001", "T1090", "T1105", "T1572", "T1568"],
        "Data Exfiltration": ["T1041", "T1048", "T1567", "T1029", "T1560"],
        "Insider Threat": ["T1078", "T1098", "T1531"],
        "Credential Theft": ["T1003", "T1003.001", "T1003.003", "T1555", "T1558", "T1558.003"],
        "Web Application Attack": ["T1190"],
        "Network Intrusion": ["T1595", "T1046", "T1018"],
        "Zero-Day Exploit": ["T1190", "T1068"],
        "Supply Chain Attack": ["T1195"],
        "Man-in-the-Middle": ["T1071"],
        "Social Engineering": ["T1566", "T1589"],
        "Unauthorized Access": ["T1078", "T1133", "T1021"],
    }

    KEYWORD_TO_TECHNIQUE = {
        "powershell": "T1059.001",
        "cmd.exe": "T1059.003",
        "scheduled task": "T1053",
        "registry": "T1112",
        "lsass": "T1003.001",
        "mimikatz": "T1003.001",
        "kerberoast": "T1558.003",
        "pass the hash": "T1550.002",
        "rdp": "T1021.001",
        "smb": "T1021.002",
        "psexec": "T1570",
        "dns tunnel": "T1572",
        "beacon": "T1071.001",
        "c2": "T1071",
        "exfiltrat": "T1041",
        "encrypt": "T1486",
        "ransom": "T1486",
        "phish": "T1566",
        "spearphish": "T1566.001",
        "brute force": "T1110",
        "password spray": "T1110.003",
        "privilege escalat": "T1068",
        "process inject": "T1055",
        "masquerad": "T1036",
        "obfuscat": "T1027",
        "account discovery": "T1087",
        "port scan": "T1046",
        "network scan": "T1046",
        "remote desktop": "T1021.001",
    }

    def __init__(self):
        self.lookup = TechniqueLookup()
        self.categorizer = TacticCategorizer()

    def map_incident_to_technique(self, incident: Any) -> Dict[str, Any]:
        existing_technique_id = getattr(incident, "mitre_technique_id", None)
        if existing_technique_id and self.lookup.validate_technique_id(existing_technique_id):
            data = self.lookup.get_by_id(existing_technique_id)
            return {
                "incident_id": getattr(incident, "incident_id", None),
                "technique_id": existing_technique_id,
                "technique_name": data["name"],
                "tactic": data["tactic"],
                "tactic_id": data["tactic_id"],
                "mapping_source": "existing_data",
                "confidence": "high",
            }

        text_to_search = " ".join(filter(None, [
            getattr(incident, "title", ""),
            getattr(incident, "description", ""),
            getattr(incident, "rule_name", ""),
        ])).lower()

        for keyword, technique_id in self.KEYWORD_TO_TECHNIQUE.items():
            if keyword in text_to_search:
                data = self.lookup.get_by_id(technique_id)
                if data:
                    return {
                        "incident_id": getattr(incident, "incident_id", None),
                        "technique_id": technique_id,
                        "technique_name": data["name"],
                        "tactic": data["tactic"],
                        "tactic_id": data["tactic_id"],
                        "mapping_source": "keyword_match",
                        "confidence": "medium",
                    }

        attack_category = getattr(incident, "attack_category", None)
        if attack_category and attack_category in self.CATEGORY_TO_TECHNIQUES:
            candidate_techniques = self.CATEGORY_TO_TECHNIQUES[attack_category]
            if candidate_techniques:
                technique_id = candidate_techniques[0]
                data = self.lookup.get_by_id(technique_id)
                if data:
                    return {
                        "incident_id": getattr(incident, "incident_id", None),
                        "technique_id": technique_id,
                        "technique_name": data["name"],
                        "tactic": data["tactic"],
                        "tactic_id": data["tactic_id"],
                        "mapping_source": "category_default",
                        "confidence": "low",
                    }

        return {
            "incident_id": getattr(incident, "incident_id", None),
            "technique_id": None,
            "technique_name": None,
            "tactic": None,
            "tactic_id": None,
            "mapping_source": "unmapped",
            "confidence": "none",
        }

    def map_incidents_batch(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        return [self.map_incident_to_technique(incident) for incident in incidents]

    def build_coverage_matrix(self, incidents: List[Any]) -> Dict[str, Any]:
        mappings = self.map_incidents_batch(incidents)
        mapped_count = sum(1 for m in mappings if m["technique_id"])
        unmapped_count = len(mappings) - mapped_count

        technique_counter = Counter(m["technique_id"] for m in mappings if m["technique_id"])
        tactic_counter = Counter(m["tactic"] for m in mappings if m["tactic"])

        confidence_breakdown = Counter(m["confidence"] for m in mappings)

        all_techniques = self.lookup.get_all_technique_ids()
        coverage_pct = round((len(technique_counter) / len(all_techniques) * 100), 2) if all_techniques else 0

        top_techniques = [
            {
                "technique_id": tid,
                "technique_name": self.lookup.get_by_id(tid)["name"] if self.lookup.get_by_id(tid) else "Unknown",
                "count": count,
            }
            for tid, count in technique_counter.most_common(15)
        ]

        return {
            "total_incidents": len(incidents),
            "mapped_incidents": mapped_count,
            "unmapped_incidents": unmapped_count,
            "mapping_rate_pct": round((mapped_count / len(incidents) * 100), 2) if incidents else 0,
            "unique_techniques_observed": len(technique_counter),
            "total_known_techniques": len(all_techniques),
            "framework_coverage_pct": coverage_pct,
            "unique_tactics_observed": len(tactic_counter),
            "confidence_breakdown": dict(confidence_breakdown),
            "top_techniques": top_techniques,
        }

    def get_full_attack_analysis(self, incidents: List[Any]) -> Dict[str, Any]:
        coverage = self.build_coverage_matrix(incidents)
        kill_chain = self.categorizer.detect_attack_chain_completeness(incidents)
        tactic_priority = self.categorizer.get_tactic_priority_ranking(incidents)

        return {
            "coverage_matrix": coverage,
            "kill_chain_analysis": kill_chain,
            "tactic_priority_ranking": tactic_priority[:10],
        }

    def suggest_technique_for_category(self, attack_category: str) -> List[Dict[str, Any]]:
        technique_ids = self.CATEGORY_TO_TECHNIQUES.get(attack_category, [])
        return self.lookup.enrich_technique_list(technique_ids)