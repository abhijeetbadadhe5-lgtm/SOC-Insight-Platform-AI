from typing import List, Dict, Any
from collections import Counter
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.compliance_mapper")


class ComplianceMapper:

    FRAMEWORK_CONTROLS = {
        "NIST CSF": {
            "total_controls": 23,
            "categories": ["Identify", "Protect", "Detect", "Respond", "Recover"],
            "mapping": {
                "Malware": ["DE.CM-4", "RS.MI-1"],
                "Phishing": ["PR.AT-1", "DE.CM-1"],
                "Brute Force": ["PR.AC-7", "DE.CM-3"],
                "Data Exfiltration": ["DE.AE-1", "RS.AN-1"],
                "Unauthorized Access": ["PR.AC-1", "PR.AC-4"],
            },
        },
        "ISO 27001": {
            "total_controls": 14,
            "categories": ["A.5", "A.6", "A.8", "A.9", "A.12", "A.13", "A.16"],
            "mapping": {
                "Malware": ["A.12.2.1"],
                "Phishing": ["A.7.2.2", "A.13.2.3"],
                "Brute Force": ["A.9.4.2"],
                "Data Exfiltration": ["A.13.1.1", "A.13.2.1"],
                "Unauthorized Access": ["A.9.1.1", "A.9.2.1"],
            },
        },
        "CIS Controls": {
            "total_controls": 18,
            "categories": ["Basic", "Foundational", "Organizational"],
            "mapping": {
                "Malware": ["CIS 10"],
                "Phishing": ["CIS 9", "CIS 14"],
                "Brute Force": ["CIS 4", "CIS 6"],
                "Data Exfiltration": ["CIS 13"],
                "Unauthorized Access": ["CIS 6", "CIS 4"],
            },
        },
        "SOC 2": {
            "total_controls": 5,
            "categories": ["Security", "Availability", "Processing Integrity", "Confidentiality", "Privacy"],
            "mapping": {
                "Malware": ["CC7.1"],
                "Phishing": ["CC6.1"],
                "Brute Force": ["CC6.1", "CC6.2"],
                "Data Exfiltration": ["CC6.7"],
                "Unauthorized Access": ["CC6.1", "CC6.3"],
            },
        },
        "PCI DSS": {
            "total_controls": 12,
            "categories": ["Network Security", "Data Protection", "Access Control", "Monitoring"],
            "mapping": {
                "Malware": ["Req 5"],
                "Phishing": ["Req 12"],
                "Brute Force": ["Req 8"],
                "Data Exfiltration": ["Req 3", "Req 10"],
                "Unauthorized Access": ["Req 7", "Req 8"],
            },
        },
    }

    def __init__(self):
        self.groq = GroqClient()

    def _calculate_coverage(self, incidents: List[Any], framework: str) -> Dict[str, Any]:
        framework_data = self.FRAMEWORK_CONTROLS.get(framework, {"total_controls": 10, "categories": [], "mapping": {}})
        categories = Counter(i.attack_category or "Other" for i in incidents)

        mapped_controls = set()
        category_control_map = []

        for category, count in categories.items():
            controls = framework_data["mapping"].get(category, [])
            if controls:
                mapped_controls.update(controls)
                category_control_map.append({
                    "attack_category": category,
                    "incident_count": count,
                    "mapped_controls": controls,
                })

        total_controls = framework_data["total_controls"]
        coverage_pct = round((len(mapped_controls) / total_controls * 100) if total_controls > 0 else 0, 2)

        all_possible_controls = set()
        for controls in framework_data["mapping"].values():
            all_possible_controls.update(controls)
        gap_controls = list(all_possible_controls - mapped_controls)

        return {
            "framework": framework,
            "total_controls": total_controls,
            "mapped_controls": list(mapped_controls),
            "coverage_percentage": coverage_pct,
            "category_mapping": category_control_map,
            "gap_controls": gap_controls,
        }

    def _identify_critical_gaps(self, incidents: List[Any], framework_results: List[Dict]) -> List[str]:
        gaps = []
        critical_count = sum(1 for i in incidents if i.severity == "critical")
        unresolved_count = sum(1 for i in incidents if i.status in ["open", "in_progress"])

        if critical_count > 0:
            gaps.append(f"{critical_count} critical-severity incidents require formal compliance documentation and evidence retention")

        if unresolved_count > 0:
            gaps.append(f"{unresolved_count} unresolved incidents may impact compliance audit readiness")

        for fr in framework_results:
            if fr["coverage_percentage"] < 50:
                gaps.append(f"{fr['framework']} control coverage is below 50%, indicating documentation or implementation gaps")

        if not gaps:
            gaps.append("No critical compliance gaps identified in this period")

        return gaps

    def _remediation_priorities(self, framework_results: List[Dict]) -> List[str]:
        priorities = []
        for fr in framework_results:
            if fr["gap_controls"]:
                priorities.append(
                    f"Address {fr['framework']} control gaps: {', '.join(fr['gap_controls'][:3])}"
                )
        if not priorities:
            priorities.append("Maintain current compliance documentation practices")
        return priorities

    def _compliance_narrative(self, framework_results: List[Dict], total_incidents: int) -> str:
        if total_incidents == 0:
            return "No incident data available for compliance mapping analysis during this period."

        avg_coverage = round(sum(fr["coverage_percentage"] for fr in framework_results) / len(framework_results), 2) if framework_results else 0

        narrative = (
            f"Compliance mapping analysis of {total_incidents} incidents across "
            f"{len(framework_results)} framework(s) shows an average control coverage of {avg_coverage}%. "
        )

        if avg_coverage >= 70:
            narrative += "This indicates strong alignment between incident response activities and compliance documentation requirements. "
        elif avg_coverage >= 40:
            narrative += "This indicates partial alignment, with opportunities to strengthen control documentation and evidence collection. "
        else:
            narrative += "This indicates significant gaps between current incident handling and compliance framework requirements. "

        narrative += "Continued mapping of incident categories to specific framework controls will support audit readiness and regulatory reporting."

        return narrative

    def map_compliance(
        self,
        incidents: List[Any],
        frameworks: List[str],
        include_gap_analysis: bool = True,
        include_remediation: bool = True,
    ) -> Dict[str, Any]:

        framework_results = []
        for framework in frameworks:
            coverage_data = self._calculate_coverage(incidents, framework)
            framework_results.append(coverage_data)

        overall_score = round(
            sum(fr["coverage_percentage"] for fr in framework_results) / len(framework_results), 2
        ) if framework_results else 0.0

        critical_gaps = []
        if include_gap_analysis:
            critical_gaps = self._identify_critical_gaps(incidents, framework_results)

        remediation_priorities = []
        if include_remediation:
            remediation_priorities = self._remediation_priorities(framework_results)

        narrative = self._compliance_narrative(framework_results, len(incidents))

        if self.groq.is_configured() and len(incidents) > 0:
            system_prompt = "You are a compliance and governance analyst. Write a factual compliance narrative based on the data provided."
            user_prompt = (
                f"Frameworks analyzed: {frameworks}. Average coverage: {overall_score}%. "
                f"Total incidents: {len(incidents)}. Write a 100-word compliance summary."
            )
            ai_narrative = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=250)
            if ai_narrative:
                narrative = ai_narrative

        return {
            "mappings": framework_results,
            "overall_compliance_score": overall_score,
            "critical_gaps": critical_gaps,
            "compliance_narrative": narrative,
            "remediation_priorities": remediation_priorities,
        }