from typing import Any, Dict, List, Optional
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.narrative_generator")


class NarrativeGenerator:

    def __init__(self):
        self.groq = GroqClient()

    def _build_timeline_summary(self, incident: Any) -> str:
        events = []
        if incident.detected_at:
            events.append(f"detected at {incident.detected_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if incident.responded_at:
            events.append(f"initial response at {incident.responded_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if incident.contained_at:
            events.append(f"contained at {incident.contained_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if incident.resolved_at:
            events.append(f"resolved at {incident.resolved_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if incident.closed_at:
            events.append(f"formally closed at {incident.closed_at.strftime('%Y-%m-%d %H:%M UTC')}")

        if not events:
            return "Timeline data is incomplete for this incident."

        return "The incident was " + ", ".join(events) + "."

    def _rule_based_narrative(self, incident: Any, audience: str) -> str:
        severity_text = incident.severity.upper()
        category = incident.attack_category or "an unclassified attack type"

        narrative = (
            f"A {severity_text}-severity security incident classified as {category} was identified "
            f"on {incident.affected_host or 'an affected system'}"
        )

        if incident.affected_user:
            narrative += f" involving user account '{incident.affected_user}'"

        narrative += ". "

        if incident.source_ip:
            narrative += f"The activity originated from source IP {incident.source_ip}"
            if incident.destination_ip:
                narrative += f" targeting destination {incident.destination_ip}"
            narrative += ". "

        if incident.mitre_technique_id and incident.mitre_technique:
            narrative += (
                f"This activity maps to MITRE ATT&CK technique {incident.mitre_technique_id} "
                f"({incident.mitre_technique})"
            )
            if incident.mitre_tactic:
                narrative += f" under the {incident.mitre_tactic} tactic"
            narrative += ". "

        if incident.mttd_hours is not None:
            narrative += f"The incident was detected within {incident.mttd_hours} hours of occurrence. "

        if incident.mttr_hours is not None:
            narrative += f"Full resolution was achieved in {incident.mttr_hours} hours. "

        if incident.false_positive:
            narrative += "Upon investigation, this incident was determined to be a false positive. "
        elif incident.status in ["resolved", "closed"]:
            narrative += "The incident has been successfully resolved and closed. "
        else:
            narrative += f"The incident remains in '{incident.status}' status pending further action. "

        if audience == "executive":
            if incident.data_breach:
                narrative += "This incident involved potential data exposure and warrants executive and legal review."
        elif audience == "technical":
            if incident.rule_name:
                narrative += f"Detection was triggered by rule: {incident.rule_name}. "
            if incident.source_tool:
                narrative += f"Source telemetry was provided by {incident.source_tool}."

        return narrative

    def _impact_assessment(self, incident: Any) -> str:
        impact_parts = []

        severity_impact = {
            "critical": "This incident poses a severe risk to business operations and data integrity.",
            "high": "This incident represents a significant security concern requiring prompt attention.",
            "medium": "This incident has moderate potential impact on operations.",
            "low": "This incident has limited potential impact and was handled through standard procedures.",
            "info": "This incident is informational with negligible operational impact.",
        }
        impact_parts.append(severity_impact.get(incident.severity, "Impact level requires further assessment."))

        if incident.data_breach:
            impact_parts.append("Confirmed or suspected data exposure increases regulatory and reputational risk.")

        if incident.affected_asset:
            impact_parts.append(f"The affected asset ({incident.affected_asset}) may require additional monitoring or remediation.")

        return " ".join(impact_parts)

    def _root_cause_analysis(self, incident: Any) -> Optional[str]:
        if incident.root_cause:
            return incident.root_cause

        category_causes = {
            "Phishing": "Likely root cause: insufficient email filtering combined with user susceptibility to social engineering.",
            "Brute Force": "Likely root cause: weak or absent account lockout policies and lack of multi-factor authentication.",
            "Malware": "Likely root cause: endpoint protection gap or user execution of malicious payload.",
            "SQL Injection": "Likely root cause: insufficient input validation in application layer.",
            "Unauthorized Access": "Likely root cause: misconfigured access controls or credential compromise.",
        }
        return category_causes.get(incident.attack_category, "Root cause analysis is pending further investigation.")

    def _prevention_steps(self, incident: Any) -> List[str]:
        category_prevention = {
            "Phishing": ["Enhance email filtering rules", "Conduct targeted phishing awareness training", "Implement DMARC/DKIM/SPF enforcement"],
            "Brute Force": ["Enforce account lockout after failed attempts", "Deploy multi-factor authentication", "Implement IP-based rate limiting"],
            "Malware": ["Update endpoint detection signatures", "Restrict execution of unsigned binaries", "Conduct user awareness training"],
            "SQL Injection": ["Implement parameterized queries", "Deploy WAF rules for injection patterns", "Conduct code security review"],
            "Unauthorized Access": ["Review and tighten access control lists", "Implement just-in-time access provisioning", "Enable detailed access logging"],
        }
        return category_prevention.get(
            incident.attack_category,
            ["Review detection rules related to this incident type", "Update incident response runbook", "Conduct post-incident review"],
        )

    def generate(
        self,
        incident: Any,
        include_timeline: bool = True,
        include_root_cause: bool = True,
        include_lessons_learned: bool = True,
        audience: str = "technical",
    ) -> Dict[str, Any]:

        narrative = None
        if self.groq.is_configured():
            system_prompt = (
                f"You are a SOC analyst writing an incident narrative for a {audience} audience. "
                f"Be factual and base your narrative only on the provided incident data."
            )
            user_prompt = (
                f"Write a 150-word incident narrative for:\n"
                f"Severity: {incident.severity}\n"
                f"Category: {incident.attack_category}\n"
                f"Affected host: {incident.affected_host}\n"
                f"Status: {incident.status}\n"
                f"MITRE technique: {incident.mitre_technique_id} {incident.mitre_technique}\n"
            )
            narrative = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=350)

        if not narrative:
            narrative = self._rule_based_narrative(incident, audience)

        result = {
            "narrative": narrative,
            "impact_assessment": self._impact_assessment(incident),
            "prevention_steps": self._prevention_steps(incident),
        }

        if include_timeline:
            result["timeline_summary"] = self._build_timeline_summary(incident)
        else:
            result["timeline_summary"] = None

        if include_root_cause:
            result["root_cause_analysis"] = self._root_cause_analysis(incident)
        else:
            result["root_cause_analysis"] = None

        if include_lessons_learned:
            result["lessons_learned"] = incident.lessons_learned or (
                f"Review detection and response procedures for {incident.attack_category or 'this incident type'} "
                f"to identify opportunities for faster detection or containment."
            )
        else:
            result["lessons_learned"] = None

        return result