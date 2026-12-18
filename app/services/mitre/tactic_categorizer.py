from typing import List, Dict, Any, Optional
from collections import Counter
import logging

from app.services.mitre.technique_lookup import TechniqueLookup
from app.config import MITRE_TACTICS

logger = logging.getLogger("soc_insight_ai.mitre.tactic_categorizer")


class TacticCategorizer:

    TACTIC_ORDER = {
        "Reconnaissance": 1, "Resource Development": 2, "Initial Access": 3,
        "Execution": 4, "Persistence": 5, "Privilege Escalation": 6,
        "Defense Evasion": 7, "Credential Access": 8, "Discovery": 9,
        "Lateral Movement": 10, "Collection": 11, "Command and Control": 12,
        "Exfiltration": 13, "Impact": 14,
    }

    TACTIC_DESCRIPTIONS = {
        "Reconnaissance": "Adversary is gathering information to plan future operations",
        "Resource Development": "Adversary is establishing resources to support operations",
        "Initial Access": "Adversary is attempting to gain an initial foothold in the network",
        "Execution": "Adversary is attempting to run malicious code",
        "Persistence": "Adversary is attempting to maintain their foothold",
        "Privilege Escalation": "Adversary is attempting to gain higher-level permissions",
        "Defense Evasion": "Adversary is attempting to avoid detection",
        "Credential Access": "Adversary is attempting to steal account names and passwords",
        "Discovery": "Adversary is trying to figure out the environment",
        "Lateral Movement": "Adversary is moving through the environment",
        "Collection": "Adversary is gathering data of interest to their goal",
        "Command and Control": "Adversary is communicating with compromised systems",
        "Exfiltration": "Adversary is stealing data",
        "Impact": "Adversary is attempting to manipulate, interrupt, or destroy systems and data",
    }

    def __init__(self):
        self.lookup = TechniqueLookup()

    def categorize_incidents(self, incidents: List[Any]) -> Dict[str, Any]:
        tactic_counts = Counter()
        tactic_incidents = {}

        for incident in incidents:
            tactic = getattr(incident, "mitre_tactic", None)
            if not tactic:
                technique_id = getattr(incident, "mitre_technique_id", None)
                if technique_id:
                    technique_data = self.lookup.get_by_id(technique_id)
                    if technique_data:
                        tactic = technique_data["tactic"]

            if tactic:
                tactic_counts[tactic] += 1
                if tactic not in tactic_incidents:
                    tactic_incidents[tactic] = []
                tactic_incidents[tactic].append(getattr(incident, "incident_id", None))

        sorted_tactics = sorted(tactic_counts.items(), key=lambda x: self.TACTIC_ORDER.get(x[0], 99))

        return {
            "total_categorized": sum(tactic_counts.values()),
            "total_uncategorized": len(incidents) - sum(tactic_counts.values()),
            "tactics": [
                {
                    "tactic": tactic,
                    "incident_count": count,
                    "kill_chain_order": self.TACTIC_ORDER.get(tactic, 99),
                    "description": self.TACTIC_DESCRIPTIONS.get(tactic, ""),
                    "incident_ids": tactic_incidents.get(tactic, [])[:20],
                }
                for tactic, count in sorted_tactics
            ],
        }

    def build_kill_chain_progression(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        categorized = self.categorize_incidents(incidents)
        progression = []

        for stage_name in sorted(self.TACTIC_ORDER.keys(), key=lambda t: self.TACTIC_ORDER[t]):
            matching = next((t for t in categorized["tactics"] if t["tactic"] == stage_name), None)
            progression.append({
                "stage": stage_name,
                "order": self.TACTIC_ORDER[stage_name],
                "observed": matching is not None,
                "incident_count": matching["incident_count"] if matching else 0,
                "description": self.TACTIC_DESCRIPTIONS.get(stage_name, ""),
            })

        return progression

    def detect_attack_chain_completeness(self, incidents: List[Any]) -> Dict[str, Any]:
        progression = self.build_kill_chain_progression(incidents)
        observed_stages = [p for p in progression if p["observed"]]

        early_stages = ["Reconnaissance", "Initial Access", "Execution"]
        late_stages = ["Exfiltration", "Impact"]

        has_early = any(p["stage"] in early_stages and p["observed"] for p in progression)
        has_late = any(p["stage"] in late_stages and p["observed"] for p in progression)

        if has_early and has_late:
            chain_status = "Complete attack chain observed — adversary progressed from initial access through to impact/exfiltration"
            risk_level = "Critical"
        elif has_late:
            chain_status = "Late-stage activity observed without clear initial access visibility — possible detection gap"
            risk_level = "High"
        elif has_early:
            chain_status = "Early-stage activity observed — adversary may be in reconnaissance or initial access phase"
            risk_level = "Medium"
        else:
            chain_status = "No clear kill chain pattern identified"
            risk_level = "Low"

        return {
            "chain_status": chain_status,
            "risk_level": risk_level,
            "stages_observed": len(observed_stages),
            "total_stages": len(progression),
            "coverage_percentage": round((len(observed_stages) / len(progression) * 100), 2) if progression else 0,
        }

    def get_tactic_priority_ranking(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        categorized = self.categorize_incidents(incidents)

        priority_weights = {
            "Impact": 10, "Exfiltration": 9, "Command and Control": 8,
            "Lateral Movement": 7, "Credential Access": 7, "Privilege Escalation": 6,
            "Defense Evasion": 5, "Persistence": 5, "Collection": 4,
            "Execution": 4, "Discovery": 3, "Initial Access": 6,
            "Resource Development": 2, "Reconnaissance": 2,
        }

        ranked = []
        for tactic_data in categorized["tactics"]:
            weight = priority_weights.get(tactic_data["tactic"], 3)
            priority_score = tactic_data["incident_count"] * weight
            ranked.append({**tactic_data, "priority_score": priority_score})

        return sorted(ranked, key=lambda x: x["priority_score"], reverse=True)