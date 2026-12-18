from typing import List, Dict, Any, Optional
from collections import Counter
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.remediation_engine")


class RemediationEngine:

    REMEDIATION_LIBRARY = {
        "Malware": {
            "title": "Strengthen endpoint malware defenses",
            "description": "Deploy or tune EDR detection rules, enable behavioral analysis, and ensure signature databases are current across all endpoints.",
            "effort": "Medium",
            "impact": "High",
            "timeline": "2-4 weeks",
            "compliance": ["NIST CSF", "CIS Controls"],
        },
        "Ransomware": {
            "title": "Implement ransomware-specific containment controls",
            "description": "Deploy network segmentation, enforce immutable backups, and implement automated isolation playbooks for early-stage ransomware indicators.",
            "effort": "High",
            "impact": "Critical",
            "timeline": "4-8 weeks",
            "compliance": ["NIST CSF", "ISO 27001", "CIS Controls"],
        },
        "Phishing": {
            "title": "Enhance email security and user awareness",
            "description": "Strengthen email gateway filtering rules, deploy DMARC/DKIM/SPF enforcement, and increase frequency of phishing simulation training.",
            "effort": "Low",
            "impact": "High",
            "timeline": "1-2 weeks",
            "compliance": ["NIST CSF", "CIS Controls"],
        },
        "Brute Force": {
            "title": "Strengthen authentication controls",
            "description": "Enforce account lockout policies, deploy MFA universally, and implement rate limiting on authentication endpoints.",
            "effort": "Low",
            "impact": "High",
            "timeline": "1-2 weeks",
            "compliance": ["NIST CSF", "ISO 27001", "CIS Controls"],
        },
        "Credential Theft": {
            "title": "Harden credential storage and access",
            "description": "Disable legacy authentication protocols, implement LSASS protection, and rotate exposed credentials immediately.",
            "effort": "Medium",
            "impact": "Critical",
            "timeline": "2-3 weeks",
            "compliance": ["NIST CSF", "ISO 27001"],
        },
        "Lateral Movement": {
            "title": "Implement network micro-segmentation",
            "description": "Deploy zero-trust network segmentation, restrict administrative protocol usage between workstations, and monitor for anomalous internal traffic.",
            "effort": "High",
            "impact": "High",
            "timeline": "6-10 weeks",
            "compliance": ["NIST CSF", "ISO 27001"],
        },
        "Data Exfiltration": {
            "title": "Deploy data loss prevention controls",
            "description": "Implement DLP policies on egress points, monitor for large outbound transfers, and restrict access to sensitive data repositories.",
            "effort": "Medium",
            "impact": "Critical",
            "timeline": "4-6 weeks",
            "compliance": ["NIST CSF", "ISO 27001", "PCI DSS"],
        },
        "SQL Injection": {
            "title": "Remediate application input validation",
            "description": "Implement parameterized queries, deploy a WAF with SQLi rule sets, and conduct application security code review.",
            "effort": "Medium",
            "impact": "High",
            "timeline": "3-5 weeks",
            "compliance": ["CIS Controls", "PCI DSS"],
        },
        "Insider Threat": {
            "title": "Strengthen insider threat monitoring program",
            "description": "Deploy UEBA tooling, implement least-privilege access reviews, and establish a formal insider threat response process.",
            "effort": "High",
            "impact": "High",
            "timeline": "8-12 weeks",
            "compliance": ["NIST CSF", "ISO 27001"],
        },
        "Unauthorized Access": {
            "title": "Tighten access control policies",
            "description": "Conduct access reviews, implement just-in-time privileged access, and enforce conditional access policies based on risk signals.",
            "effort": "Medium",
            "impact": "Medium",
            "timeline": "3-5 weeks",
            "compliance": ["NIST CSF", "ISO 27001", "CIS Controls"],
        },
    }

    GENERIC_QUICK_WINS = [
        {
            "title": "Tune high-false-positive detection rules",
            "description": "Review the top 10 alert rules generating false positives and adjust thresholds or add suppression logic.",
            "effort": "Low",
            "impact": "Medium",
            "timeline": "1 week",
            "compliance": ["NIST CSF"],
        },
        {
            "title": "Update SOC runbooks for common incident types",
            "description": "Document and standardize response procedures for the most frequent incident categories to reduce MTTR.",
            "effort": "Low",
            "impact": "Medium",
            "timeline": "2 weeks",
            "compliance": ["ISO 27001"],
        },
    ]

    GENERIC_LONG_TERM = [
        {
            "title": "Mature SOC detection engineering program",
            "description": "Establish a formal detection-as-code pipeline with version control, testing, and continuous tuning of detection rules.",
            "effort": "High",
            "impact": "High",
            "timeline": "3-6 months",
            "compliance": ["NIST CSF", "ISO 27001"],
        },
        {
            "title": "Implement SOAR for automated response",
            "description": "Deploy security orchestration to automate containment actions for common, well-understood incident types.",
            "effort": "High",
            "impact": "High",
            "timeline": "4-6 months",
            "compliance": ["NIST CSF", "CIS Controls"],
        },
    ]

    def __init__(self):
        self.groq = GroqClient()

    def _analyze_incidents(self, incidents: List[Any]) -> Dict[str, Any]:
        if not incidents:
            return {"total": 0, "categories": Counter(), "techniques": Counter()}

        categories = Counter(i.attack_category or "Other" for i in incidents)
        techniques = Counter(i.mitre_technique_id for i in incidents if i.mitre_technique_id)
        false_positives = sum(1 for i in incidents if i.false_positive)
        unresolved = sum(1 for i in incidents if i.status in ["open", "in_progress"])

        return {
            "total": len(incidents),
            "categories": categories,
            "techniques": techniques,
            "false_positive_count": false_positives,
            "false_positive_rate": round((false_positives / len(incidents) * 100), 2),
            "unresolved_count": unresolved,
        }

    def _build_recommendation(self, idx: int, category: str, count: int, priority: str) -> Dict[str, Any]:
        template = self.REMEDIATION_LIBRARY.get(category)
        if not template:
            template = {
                "title": f"Improve detection and response for {category}",
                "description": f"Review {count} incidents categorized as {category} to identify common root causes and implement targeted controls.",
                "effort": "Medium",
                "impact": "Medium",
                "timeline": "3-4 weeks",
                "compliance": ["NIST CSF"],
            }

        return {
            "id": idx,
            "category": category,
            "priority": priority,
            "title": template["title"],
            "description": template["description"],
            "implementation_effort": template["effort"],
            "expected_impact": template["impact"],
            "timeline": template["timeline"],
            "resources_required": ["Security Engineering", "SOC Team"],
            "compliance_alignment": template["compliance"],
            "mitre_techniques_addressed": [],
        }

    def _determine_priority(self, count: int, total: int) -> str:
        ratio = count / total if total > 0 else 0
        if ratio > 0.25:
            return "critical"
        elif ratio > 0.1:
            return "high"
        return "medium"

    def _build_roadmap(self, critical_actions: List[Dict], quick_wins: List[Dict], long_term: List[Dict]) -> str:
        roadmap = "Implementation Roadmap:\n\n"
        roadmap += "Phase 1 (0-4 weeks) - Immediate Actions:\n"
        for action in critical_actions[:3]:
            roadmap += f"  - {action['title']} ({action['timeline']})\n"
        for win in quick_wins[:2]:
            roadmap += f"  - {win['title']} ({win['timeline']})\n"

        roadmap += "\nPhase 2 (1-3 months) - Structural Improvements:\n"
        for action in critical_actions[3:6]:
            roadmap += f"  - {action['title']} ({action['timeline']})\n"

        roadmap += "\nPhase 3 (3-6 months) - Strategic Maturity:\n"
        for item in long_term[:3]:
            roadmap += f"  - {item['title']} ({item['timeline']})\n"

        return roadmap

    def generate(
        self,
        incidents: List[Any],
        focus: str = "all",
        priority: str = "high",
        include_quick_wins: bool = True,
        include_long_term: bool = True,
    ) -> Dict[str, Any]:
        analysis = self._analyze_incidents(incidents)
        total = analysis["total"]

        if total == 0:
            return {
                "total_recommendations": 0,
                "quick_wins": [],
                "long_term_improvements": [],
                "critical_actions": [],
                "implementation_roadmap": "No incident data available to generate recommendations.",
                "expected_posture_improvement": None,
            }

        critical_actions = []
        idx = 1
        for category, count in analysis["categories"].most_common(8):
            rec_priority = self._determine_priority(count, total)
            if priority != "all" and rec_priority != priority and not (priority == "high" and rec_priority == "critical"):
                continue
            critical_actions.append(self._build_recommendation(idx, category, count, rec_priority))
            idx += 1

        quick_wins = []
        if include_quick_wins:
            for qw in self.GENERIC_QUICK_WINS:
                quick_wins.append({
                    "id": idx,
                    "category": "Process Improvement",
                    "priority": "medium",
                    "title": qw["title"],
                    "description": qw["description"],
                    "implementation_effort": qw["effort"],
                    "expected_impact": qw["impact"],
                    "timeline": qw["timeline"],
                    "resources_required": ["SOC Team"],
                    "compliance_alignment": qw["compliance"],
                    "mitre_techniques_addressed": [],
                })
                idx += 1

        long_term = []
        if include_long_term:
            for lt in self.GENERIC_LONG_TERM:
                long_term.append({
                    "id": idx,
                    "category": "Strategic Initiative",
                    "priority": "medium",
                    "title": lt["title"],
                    "description": lt["description"],
                    "implementation_effort": lt["effort"],
                    "expected_impact": lt["impact"],
                    "timeline": lt["timeline"],
                    "resources_required": ["Security Engineering", "Management"],
                    "compliance_alignment": lt["compliance"],
                    "mitre_techniques_addressed": [],
                })
                idx += 1

        roadmap_text = self._build_roadmap(critical_actions, quick_wins, long_term)

        if self.groq.is_configured() and analysis.get("false_positive_rate", 0) > 0:
            system_prompt = "You are a SOC remediation strategist. Provide a brief implementation roadmap narrative."
            user_prompt = (
                f"Based on {total} incidents with {analysis['false_positive_rate']}% false positive rate "
                f"and top categories {dict(analysis['categories'].most_common(3))}, "
                f"write a 100-word implementation roadmap summary."
            )
            ai_roadmap = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=250)
            if ai_roadmap:
                roadmap_text = ai_roadmap

        total_recs = len(critical_actions) + len(quick_wins) + len(long_term)
        expected_improvement = min(25, int(total_recs * 2.5))

        return {
            "total_recommendations": total_recs,
            "quick_wins": quick_wins,
            "long_term_improvements": long_term,
            "critical_actions": critical_actions,
            "implementation_roadmap": roadmap_text,
            "expected_posture_improvement": expected_improvement,
        }