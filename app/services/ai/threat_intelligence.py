from typing import List, Dict, Any, Optional
from collections import Counter
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.threat_intelligence")


class ThreatIntelligenceGenerator:

    def __init__(self):
        self.groq = GroqClient()

    def _aggregate_incident_data(self, incidents: List[Any]) -> Dict[str, Any]:
        if not incidents:
            return {"total": 0}

        categories = Counter(i.attack_category or "Other" for i in incidents)
        tactics = Counter(i.mitre_tactic for i in incidents if i.mitre_tactic)
        techniques = Counter(
            f"{i.mitre_technique_id}: {i.mitre_technique}"
            for i in incidents if i.mitre_technique_id
        )
        source_ips = Counter(i.source_ip for i in incidents if i.source_ip)
        affected_hosts = Counter(i.affected_host for i in incidents if i.affected_host)

        cve_set = set()
        for i in incidents:
            if i.cve_ids:
                cve_set.update(c.strip() for c in i.cve_ids.split(",") if c.strip())

        return {
            "total": len(incidents),
            "top_categories": categories.most_common(8),
            "top_tactics": tactics.most_common(8),
            "top_techniques": techniques.most_common(10),
            "top_source_ips": source_ips.most_common(10),
            "top_affected_hosts": affected_hosts.most_common(10),
            "unique_cves": list(cve_set)[:20],
            "critical_count": sum(1 for i in incidents if i.severity == "critical"),
            "high_count": sum(1 for i in incidents if i.severity == "high"),
        }

    def _rule_based_landscape(self, agg: Dict[str, Any], focus_areas: Optional[List[str]]) -> str:
        if agg.get("total", 0) == 0:
            return "No significant threat activity was observed during this period. The threat landscape remains stable."

        top_cats = agg.get("top_categories", [])
        cat_text = ", ".join(f"{cat} ({count} incidents)" for cat, count in top_cats[:3])

        landscape = (
            f"Analysis of {agg['total']} security events during this period reveals "
            f"the dominant threat categories were {cat_text}. "
        )

        top_tactics = agg.get("top_tactics", [])
        if top_tactics:
            tactic_text = ", ".join(t for t, c in top_tactics[:3])
            landscape += f"From a MITRE ATT&CK perspective, adversary activity concentrated around the {tactic_text} tactics. "

        if agg.get("critical_count", 0) > 0:
            landscape += (
                f"{agg['critical_count']} critical-severity events indicate active threats requiring "
                f"immediate containment and forensic review. "
            )

        unique_cves = agg.get("unique_cves", [])
        if unique_cves:
            landscape += f"Exploitation attempts referencing {len(unique_cves)} distinct CVE(s) were observed, suggesting opportunistic exploitation of known vulnerabilities. "

        landscape += "Continued monitoring of emerging indicators of compromise and proactive threat hunting is recommended."

        return landscape

    def _identify_emerging_threats(self, agg: Dict[str, Any]) -> List[str]:
        emerging = []
        top_cats = agg.get("top_categories", [])

        watch_categories = ["Ransomware", "Zero-Day Exploit", "Supply Chain Attack", "Data Exfiltration"]
        for cat, count in top_cats:
            if cat in watch_categories and count > 0:
                emerging.append(f"{cat} activity detected ({count} incidents) — requires heightened monitoring")

        if not emerging:
            emerging.append("No emerging high-impact threat categories identified this period")

        return emerging

    def _mitre_tactic_insights(self, agg: Dict[str, Any]) -> List[Dict[str, str]]:
        insights = []
        tactic_descriptions = {
            "Initial Access": "Adversaries are attempting to gain an initial foothold in the environment",
            "Execution": "Malicious code execution attempts detected on endpoints",
            "Persistence": "Attempts to maintain long-term access were observed",
            "Privilege Escalation": "Adversaries are attempting to gain higher-level permissions",
            "Defense Evasion": "Techniques to avoid detection by security controls are in use",
            "Credential Access": "Attempts to steal account credentials were identified",
            "Discovery": "Reconnaissance activity within the environment was detected",
            "Lateral Movement": "Adversaries are attempting to move between systems",
            "Collection": "Data gathering activity prior to potential exfiltration observed",
            "Command and Control": "Malicious command and control channel activity detected",
            "Exfiltration": "Attempts to extract data from the environment were identified",
            "Impact": "Activity aimed at disrupting or destroying systems/data observed",
        }

        for tactic, count in agg.get("top_tactics", [])[:6]:
            insights.append({
                "tactic": tactic,
                "incident_count": str(count),
                "insight": tactic_descriptions.get(tactic, f"{count} incidents mapped to this tactic"),
            })

        return insights

    def _ioc_summary(self, agg: Dict[str, Any]) -> str:
        top_ips = agg.get("top_source_ips", [])
        hosts = agg.get("top_affected_hosts", [])

        if not top_ips and not hosts:
            return "No significant indicators of compromise identified for correlation."

        parts = []
        if top_ips:
            ip_list = ", ".join(ip for ip, c in top_ips[:5])
            parts.append(f"Repeated source IP activity from: {ip_list}")
        if hosts:
            host_list = ", ".join(h for h, c in hosts[:5])
            parts.append(f"Most frequently affected hosts: {host_list}")

        return ". ".join(parts) + "."

    def _recommended_hunts(self, agg: Dict[str, Any]) -> List[str]:
        hunts = []
        top_tactics = [t for t, c in agg.get("top_tactics", [])]

        if "Lateral Movement" in top_tactics:
            hunts.append("Hunt for anomalous SMB/RDP authentication patterns across endpoints")
        if "Credential Access" in top_tactics:
            hunts.append("Search for LSASS memory access attempts and credential dumping tools")
        if "Command and Control" in top_tactics:
            hunts.append("Review DNS query logs for beaconing patterns and unusual domain lookups")
        if "Persistence" in top_tactics:
            hunts.append("Audit scheduled tasks, services, and registry run keys for unauthorized entries")
        if not hunts:
            hunts.append("Conduct baseline threat hunt across endpoint and network telemetry")

        return hunts

    def _severity_outlook(self, agg: Dict[str, Any]) -> str:
        critical = agg.get("critical_count", 0)
        high = agg.get("high_count", 0)
        total = agg.get("total", 1)

        if total == 0:
            return "Stable"

        severe_ratio = (critical + high) / total
        if severe_ratio > 0.3:
            return "Deteriorating"
        elif severe_ratio > 0.15:
            return "Elevated"
        return "Stable"

    def generate(
        self,
        incidents: List[Any],
        focus_areas: Optional[List[str]] = None,
        include_mitre: bool = True,
        include_iocs: bool = True,
    ) -> Dict[str, Any]:
        agg = self._aggregate_incident_data(incidents)

        landscape = None
        if self.groq.is_configured() and agg.get("total", 0) > 0:
            system_prompt = (
                "You are a cyber threat intelligence analyst. Write a factual threat landscape "
                "summary based only on the provided incident data. Be specific and actionable."
            )
            cats_text = ", ".join(f"{c} ({n})" for c, n in agg.get("top_categories", [])[:5])
            user_prompt = (
                f"Write a 150-200 word threat landscape summary based on this data:\n"
                f"Total incidents: {agg['total']}\n"
                f"Top categories: {cats_text}\n"
                f"Critical: {agg.get('critical_count', 0)}, High: {agg.get('high_count', 0)}"
            )
            landscape = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=400)

        if not landscape:
            landscape = self._rule_based_landscape(agg, focus_areas)

        top_actors = []
        unique_cves = agg.get("unique_cves", [])
        if unique_cves:
            top_actors.append(f"Unattributed actors exploiting {len(unique_cves)} known CVE(s)")

        result = {
            "threat_landscape": landscape,
            "top_threat_actors": top_actors or ["No specific threat actors attributed in this period"],
            "emerging_threats": self._identify_emerging_threats(agg),
            "threat_severity_outlook": self._severity_outlook(agg),
            "recommended_hunts": self._recommended_hunts(agg),
        }

        if include_mitre:
            result["mitre_tactic_insights"] = self._mitre_tactic_insights(agg)
        else:
            result["mitre_tactic_insights"] = []

        if include_iocs:
            result["ioc_summary"] = self._ioc_summary(agg)
        else:
            result["ioc_summary"] = None

        return result