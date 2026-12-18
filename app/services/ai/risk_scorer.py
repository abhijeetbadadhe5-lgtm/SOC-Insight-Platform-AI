from typing import List, Dict, Any, Optional
from collections import Counter
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.risk_scorer")


class RiskScorer:

    SEVERITY_WEIGHTS = {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 1.5, "info": 0.5}

    def __init__(self):
        self.groq = GroqClient()

    def _calculate_severity_component(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        total_weight = sum(self.SEVERITY_WEIGHTS.get(i.severity, 4.0) for i in incidents)
        max_possible = len(incidents) * 10.0
        return round((total_weight / max_possible) * 10, 2) if max_possible > 0 else 0.0

    def _calculate_breach_component(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        breach_count = sum(1 for i in incidents if i.data_breach)
        return round(min(10.0, (breach_count / len(incidents)) * 30), 2)

    def _calculate_exposure_component(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        unpatched = sum(1 for i in incidents if i.requires_patching)
        unresolved = sum(1 for i in incidents if i.status in ["open", "in_progress"])
        exposure_ratio = (unpatched + unresolved) / (len(incidents) * 2)
        return round(min(10.0, exposure_ratio * 10), 2)

    def _calculate_velocity_component(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        escalated = sum(1 for i in incidents if i.escalated)
        ratio = escalated / len(incidents)
        return round(min(10.0, ratio * 15), 2)

    def _calculate_confidence_component(self, incidents: List[Any]) -> float:
        confidence_scores = [i.confidence_score for i in incidents if i.confidence_score is not None]
        if not confidence_scores:
            return 5.0
        avg_confidence = sum(confidence_scores) / len(confidence_scores)
        return round(10 - (avg_confidence / 10), 2)

    def _risk_level_from_score(self, score: float) -> str:
        if score >= 7.5:
            return "Critical"
        elif score >= 5.5:
            return "High"
        elif score >= 3.0:
            return "Medium"
        return "Low"

    def _top_risk_factors(self, incidents: List[Any], components: Dict[str, float]) -> List[str]:
        factors = []

        if components["severity"] >= 6:
            critical_count = sum(1 for i in incidents if i.severity == "critical")
            factors.append(f"High concentration of severe incidents ({critical_count} critical)")

        if components["breach"] >= 3:
            breach_count = sum(1 for i in incidents if i.data_breach)
            factors.append(f"{breach_count} confirmed or suspected data breach event(s)")

        if components["exposure"] >= 5:
            unpatched = sum(1 for i in incidents if i.requires_patching)
            factors.append(f"{unpatched} incidents linked to unpatched vulnerabilities")

        if components["velocity"] >= 4:
            escalated = sum(1 for i in incidents if i.escalated)
            factors.append(f"{escalated} incidents required escalation, indicating response strain")

        categories = Counter(i.attack_category or "Other" for i in incidents)
        top_cat, top_count = categories.most_common(1)[0] if categories else ("Unknown", 0)
        if top_count > len(incidents) * 0.3:
            factors.append(f"Concentration risk: {top_cat} represents {round(top_count/len(incidents)*100)}% of all incidents")

        if not factors:
            factors.append("No significant elevated risk factors identified")

        return factors

    def _mitigation_priority(self, components: Dict[str, float]) -> List[str]:
        sorted_components = sorted(components.items(), key=lambda x: x[1], reverse=True)
        priority_map = {
            "severity": "Reduce severity through improved preventive controls and patching cadence",
            "breach": "Implement data loss prevention and access controls to limit breach exposure",
            "exposure": "Accelerate vulnerability remediation and incident closure timelines",
            "velocity": "Strengthen first-line triage capacity to reduce escalation rate",
            "confidence": "Improve detection confidence through enrichment and correlation rules",
        }
        return [priority_map[comp] for comp, score in sorted_components[:3] if score > 2]

    def _risk_trend(self, incidents: List[Any]) -> Optional[str]:
        if len(incidents) < 10:
            return None

        sorted_incidents = sorted(incidents, key=lambda i: i.detected_at or 0)
        midpoint = len(sorted_incidents) // 2
        first_half = sorted_incidents[:midpoint]
        second_half = sorted_incidents[midpoint:]

        first_severity = sum(self.SEVERITY_WEIGHTS.get(i.severity, 4.0) for i in first_half) / max(1, len(first_half))
        second_severity = sum(self.SEVERITY_WEIGHTS.get(i.severity, 4.0) for i in second_half) / max(1, len(second_half))

        diff = second_severity - first_severity
        if diff > 1.0:
            return "Worsening"
        elif diff < -1.0:
            return "Improving"
        return "Stable"

    def score(self, incidents: List[Any], include_trend: bool = True) -> Dict[str, Any]:
        if not incidents:
            return {
                "overall_risk_score": 0.0,
                "risk_level": "Low",
                "risk_components": {},
                "top_risk_factors": ["No incident data available for risk assessment"],
                "risk_trend": None,
                "risk_narrative": "No incidents were recorded during this period, resulting in a minimal risk profile.",
                "mitigation_priority": [],
            }

        components = {
            "severity": self._calculate_severity_component(incidents),
            "breach": self._calculate_breach_component(incidents),
            "exposure": self._calculate_exposure_component(incidents),
            "velocity": self._calculate_velocity_component(incidents),
            "confidence": self._calculate_confidence_component(incidents),
        }

        weights = {"severity": 0.35, "breach": 0.25, "exposure": 0.20, "velocity": 0.10, "confidence": 0.10}
        overall_score = round(sum(components[k] * weights[k] for k in components), 2)
        risk_level = self._risk_level_from_score(overall_score)
        top_factors = self._top_risk_factors(incidents, components)
        mitigation = self._mitigation_priority(components)

        risk_trend = self._risk_trend(incidents) if include_trend else None

        narrative = (
            f"Based on analysis of {len(incidents)} incidents, the overall risk score is {overall_score}/10, "
            f"placing the organization in the '{risk_level}' risk category. "
        )
        if top_factors and top_factors[0] != "No significant elevated risk factors identified":
            narrative += f"The primary risk driver is: {top_factors[0]}. "
        if risk_trend == "Worsening":
            narrative += "The risk trajectory is worsening compared to the earlier portion of this period, warranting closer monitoring."
        elif risk_trend == "Improving":
            narrative += "The risk trajectory is improving compared to the earlier portion of this period."

        if self.groq.is_configured():
            system_prompt = "You are a cybersecurity risk analyst. Write a concise, factual risk narrative based only on provided data."
            user_prompt = (
                f"Overall risk score: {overall_score}/10 ({risk_level}). "
                f"Components: {components}. Top factors: {top_factors[:3]}. "
                f"Write a 100-word risk narrative."
            )
            ai_narrative = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=250)
            if ai_narrative:
                narrative = ai_narrative

        return {
            "overall_risk_score": overall_score,
            "risk_level": risk_level,
            "risk_components": components,
            "top_risk_factors": top_factors,
            "risk_trend": risk_trend,
            "risk_narrative": narrative,
            "mitigation_priority": mitigation,
        }