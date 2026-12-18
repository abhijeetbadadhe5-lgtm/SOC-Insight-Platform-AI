from typing import Dict, Any, List, Optional
import logging

from app.services.ai.groq_client import GroqClient
from app.config import settings

logger = logging.getLogger("soc_insight_ai.ai.maturity_assessor")


class MaturityAssessor:

    DIMENSIONS = [
        "Detection Capability",
        "Response & Containment",
        "Threat Intelligence Integration",
        "Process & Documentation",
        "Tooling & Automation",
        "Reporting & Metrics",
    ]

    def __init__(self):
        self.groq = GroqClient()

    def _score_detection_capability(self, metrics: Dict[str, Any]) -> int:
        fp_rate = metrics.get("false_positive_rate", 50)
        total = metrics.get("total", 0)

        if total == 0:
            return 30

        score = 100
        score -= min(60, fp_rate * 1.5)
        return max(10, min(100, int(score)))

    def _score_response_containment(self, metrics: Dict[str, Any]) -> int:
        closure_rate = metrics.get("closure_rate", 0)
        return max(10, min(100, int(closure_rate)))

    def _score_threat_intel(self, metrics: Dict[str, Any]) -> int:
        top_categories = metrics.get("top_categories", [])
        if len(top_categories) >= 3:
            return 65
        elif len(top_categories) >= 1:
            return 45
        return 25

    def _score_process_documentation(self, metrics: Dict[str, Any]) -> int:
        closure_rate = metrics.get("closure_rate", 0)
        if closure_rate >= 90:
            return 75
        elif closure_rate >= 70:
            return 55
        return 35

    def _score_tooling_automation(self, metrics: Dict[str, Any]) -> int:
        total = metrics.get("total", 0)
        if total > 500:
            return 60
        elif total > 100:
            return 50
        return 35

    def _score_reporting_metrics(self, metrics: Dict[str, Any]) -> int:
        return 70 if metrics.get("total", 0) > 0 else 20

    def _maturity_level_from_score(self, score: int) -> str:
        for level, (low, high) in settings.SOC_MATURITY_THRESHOLDS.items():
            if low <= score <= high:
                return level.title()
        return "Initial"

    def _dimension_strengths_gaps(self, dimension: str, score: int) -> tuple:
        strength_map = {
            "Detection Capability": {
                "high": ["Low false positive rate indicates well-tuned detection rules", "Consistent alert triage process in place"],
                "low": ["Detection rules are generating high noise levels", "Alert fatigue risk among analysts"],
            },
            "Response & Containment": {
                "high": ["Strong incident closure rate demonstrates effective triage", "Response procedures are being followed consistently"],
                "low": ["Incident backlog risk due to low closure rate", "Response procedures may need streamlining"],
            },
            "Threat Intelligence Integration": {
                "high": ["Diverse attack category coverage indicates broad visibility", "Multiple threat vectors are being tracked"],
                "low": ["Limited visibility into diverse attack patterns", "Threat intelligence feeds may not be fully integrated"],
            },
            "Process & Documentation": {
                "high": ["Documented processes are supporting consistent outcomes", "Runbooks appear to be effectively utilized"],
                "low": ["Process documentation may be incomplete or outdated", "Inconsistent incident handling observed"],
            },
            "Tooling & Automation": {
                "high": ["Tooling appears capable of handling incident volume", "Automation is reducing manual analyst burden"],
                "low": ["Manual processes may not scale with incident volume", "Limited automation increases MTTR risk"],
            },
            "Reporting & Metrics": {
                "high": ["Active metrics collection supports data-driven decisions", "Reporting cadence appears established"],
                "low": ["Limited historical data available for trend analysis", "Metrics collection needs improvement"],
            },
        }

        entry = strength_map.get(dimension, {"high": ["Performing adequately"], "low": ["Needs improvement"]})
        if score >= 65:
            return entry["high"], []
        else:
            return [], entry["low"]

    def _dimension_actions(self, dimension: str, score: int) -> List[str]:
        action_map = {
            "Detection Capability": [
                "Tune top false-positive-generating detection rules",
                "Implement detection-as-code with version control",
                "Establish quarterly detection rule review cadence",
            ],
            "Response & Containment": [
                "Document and standardize incident response playbooks",
                "Implement SLA tracking for incident response stages",
                "Conduct tabletop exercises for major incident scenarios",
            ],
            "Threat Intelligence Integration": [
                "Integrate commercial or open-source threat intelligence feeds",
                "Establish IOC enrichment pipeline for incoming alerts",
                "Subscribe to sector-specific threat intelligence sharing groups",
            ],
            "Process & Documentation": [
                "Create or update SOC standard operating procedures",
                "Implement a centralized knowledge base for analysts",
                "Establish post-incident review (lessons learned) process",
            ],
            "Tooling & Automation": [
                "Evaluate SOAR platform for automating repetitive response actions",
                "Integrate SIEM with ticketing system for streamlined workflows",
                "Automate enrichment of alerts with contextual data",
            ],
            "Reporting & Metrics": [
                "Establish monthly SOC performance reporting cadence",
                "Define and track SLA compliance metrics",
                "Implement automated dashboard for real-time visibility",
            ],
        }
        actions = action_map.get(dimension, ["Review and improve current practices"])
        return actions if score < 70 else actions[:1]

    def _build_narrative(self, overall_score: int, level: str, dimensions: List[Dict]) -> str:
        weakest = min(dimensions, key=lambda d: d["current_score"])
        strongest = max(dimensions, key=lambda d: d["current_score"])

        narrative = (
            f"The organization's Security Operations Center currently operates at a maturity level of "
            f"'{level}' with an overall maturity score of {overall_score}/100. "
            f"The strongest capability area is {strongest['dimension']} (score: {strongest['current_score']}/100), "
            f"reflecting solid operational performance in this domain. "
            f"The area requiring the most attention is {weakest['dimension']} (score: {weakest['current_score']}/100), "
            f"which represents the primary opportunity for capability uplift. "
        )

        if overall_score < 40:
            narrative += (
                "The SOC is in an early stage of development, with reactive processes dominating operations. "
                "Investment in foundational detection and response capabilities should be prioritized."
            )
        elif overall_score < 60:
            narrative += (
                "The SOC has established baseline capabilities but lacks consistency and documented processes. "
                "Formalizing procedures and improving tooling integration will drive the next maturity gains."
            )
        elif overall_score < 80:
            narrative += (
                "The SOC demonstrates managed, repeatable processes across most functions. "
                "Focus should shift toward automation and proactive threat hunting to reach optimized maturity."
            )
        else:
            narrative += (
                "The SOC operates at a highly mature level with strong, consistent performance across all dimensions. "
                "Continued investment in advanced analytics and threat intelligence will sustain this leading position."
            )

        return narrative

    def _benchmark_comparison(self, overall_score: int) -> str:
        if overall_score >= 80:
            return "This SOC performs above the industry average maturity benchmark of 55-65 for mid-to-large enterprises."
        elif overall_score >= 55:
            return "This SOC performs in line with the industry average maturity benchmark for comparable organizations."
        else:
            return "This SOC currently performs below the industry average maturity benchmark of 55-65, indicating room for structured improvement."

    def _estimate_time_to_target(self, current_score: int, target_level: Optional[str]) -> Optional[str]:
        if not target_level:
            return None

        target_ranges = settings.SOC_MATURITY_THRESHOLDS.get(target_level.lower())
        if not target_ranges:
            return None

        target_score = target_ranges[0]
        gap = target_score - current_score

        if gap <= 0:
            return "Target level already achieved"
        elif gap <= 15:
            return "3-6 months with focused improvement initiatives"
        elif gap <= 30:
            return "6-12 months with sustained investment"
        else:
            return "12-24 months with comprehensive program transformation"

    def assess(
        self,
        metrics: Dict[str, Any],
        include_roadmap: bool = True,
        include_benchmarks: bool = True,
        target_level: Optional[str] = None,
    ) -> Dict[str, Any]:

        scores = {
            "Detection Capability": self._score_detection_capability(metrics),
            "Response & Containment": self._score_response_containment(metrics),
            "Threat Intelligence Integration": self._score_threat_intel(metrics),
            "Process & Documentation": self._score_process_documentation(metrics),
            "Tooling & Automation": self._score_tooling_automation(metrics),
            "Reporting & Metrics": self._score_reporting_metrics(metrics),
        }

        overall_score = int(sum(scores.values()) / len(scores))
        overall_level = self._maturity_level_from_score(overall_score)

        dimensions = []
        for dim_name, score in scores.items():
            strengths, gaps = self._dimension_strengths_gaps(dim_name, score)
            dimensions.append({
                "dimension": dim_name,
                "current_score": score,
                "max_score": 100,
                "maturity_level": self._maturity_level_from_score(score),
                "strengths": strengths,
                "gaps": gaps,
                "improvement_actions": self._dimension_actions(dim_name, score),
            })

        narrative = self._build_narrative(overall_score, overall_level, dimensions)

        if self.groq.is_configured():
            system_prompt = "You are a SOC maturity assessment expert using a CMM-style framework. Be specific and data-driven."
            user_prompt = (
                f"The SOC has an overall maturity score of {overall_score}/100 (level: {overall_level}). "
                f"Dimension scores: {scores}. Write a 150-word maturity narrative."
            )
            ai_narrative = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=350)
            if ai_narrative:
                narrative = ai_narrative

        result = {
            "overall_maturity_score": overall_score,
            "overall_maturity_level": overall_level,
            "dimensions": dimensions,
            "assessment_narrative": narrative,
        }

        if include_benchmarks:
            result["benchmark_comparison"] = self._benchmark_comparison(overall_score)
        else:
            result["benchmark_comparison"] = None

        if include_roadmap:
            roadmap_lines = ["Maturity Improvement Roadmap:\n"]
            sorted_dims = sorted(dimensions, key=lambda d: d["current_score"])
            for dim in sorted_dims[:3]:
                roadmap_lines.append(f"\n{dim['dimension']} (current: {dim['current_score']}/100):")
                for action in dim["improvement_actions"]:
                    roadmap_lines.append(f"  - {action}")
            result["improvement_roadmap"] = "\n".join(roadmap_lines)
        else:
            result["improvement_roadmap"] = None

        result["estimated_time_to_target"] = self._estimate_time_to_target(overall_score, target_level)

        return result