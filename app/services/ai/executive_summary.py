from typing import Optional, List, Dict, Any
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.executive_summary")


class ExecutiveSummaryGenerator:

    def __init__(self):
        self.groq = GroqClient()

    def _build_system_prompt(self, audience: str, tone: str) -> str:
        audience_context = {
            "executive": "C-level executives with limited technical background, focused on business risk and ROI",
            "technical": "technical security teams who need detailed operational context",
            "board": "board of directors focused on governance, liability, and strategic risk",
            "management": "SOC and IT management focused on operational performance and resourcing",
        }
        tone_instruction = {
            "formal": "Use formal, professional business language.",
            "concise": "Be extremely concise. Use short sentences and avoid elaboration.",
            "detailed": "Provide thorough context and explain implications in depth.",
            "urgent": "Convey appropriate urgency where critical issues exist, without being alarmist.",
        }

        return (
            f"You are a senior cybersecurity SOC reporting analyst writing an executive summary "
            f"for {audience_context.get(audience, audience_context['executive'])}. "
            f"{tone_instruction.get(tone, tone_instruction['formal'])} "
            f"Always be factual and base conclusions only on the data provided. "
            f"Never invent statistics that were not given to you."
        )

    def _build_user_prompt(self, metrics: Dict[str, Any], period_label: Optional[str], max_words: int) -> str:
        period_text = period_label or "the reporting period"
        total = metrics.get("total", 0)

        if total == 0:
            return f"No security incidents were recorded during {period_text}. Write a brief summary noting this."

        critical = metrics.get("critical", 0)
        high = metrics.get("high", 0)
        fp_rate = metrics.get("false_positive_rate", 0)
        closure_rate = metrics.get("closure_rate", 0)
        top_categories = metrics.get("top_categories", [])
        categories_text = ", ".join([f"{cat} ({count})" for cat, count in top_categories])

        return (
            f"Write an executive summary in no more than {max_words} words covering the SOC's performance "
            f"during {period_text}.\n\n"
            f"Data:\n"
            f"- Total incidents: {total}\n"
            f"- Critical severity: {critical}\n"
            f"- High severity: {high}\n"
            f"- False positive rate: {fp_rate}%\n"
            f"- Incident closure rate: {closure_rate}%\n"
            f"- Top attack categories: {categories_text}\n\n"
            f"Cover: overall security posture, notable risk areas, and a forward-looking statement. "
            f"Do not use bullet points, write in flowing prose paragraphs."
        )

    def _rule_based_summary(self, metrics: Dict[str, Any], period_label: Optional[str]) -> str:
        total = metrics.get("total", 0)
        period_text = period_label or "the reporting period"

        if total == 0:
            return f"No security incidents were recorded during {period_text}. The security posture remains stable with no reportable events."

        critical = metrics.get("critical", 0)
        high = metrics.get("high", 0)
        fp_rate = metrics.get("false_positive_rate", 0)
        closure_rate = metrics.get("closure_rate", 0)

        risk_tone = "elevated" if critical > 0 else ("moderate" if high > 0 else "low")

        summary = (
            f"During {period_text}, the Security Operations Center processed {total} security incidents, "
            f"reflecting a {risk_tone} risk environment. Of these, {critical} were classified as critical "
            f"severity and {high} as high severity, requiring immediate analyst attention and escalation. "
            f"The team maintained a false positive rate of {fp_rate}%, and successfully closed "
            f"{closure_rate}% of all reported incidents within the period. "
        )

        if closure_rate >= 90:
            summary += "This reflects strong incident response discipline and effective triage processes. "
        elif closure_rate >= 70:
            summary += "While response performance is adequate, there remains room to improve resolution velocity. "
        else:
            summary += "The closure rate indicates a backlog risk that should be addressed through additional resourcing or process improvements. "

        if fp_rate > 25:
            summary += "The elevated false positive rate suggests detection rule tuning is needed to reduce analyst fatigue. "

        summary += "Continued investment in detection engineering and analyst training is recommended to sustain and improve this posture going forward."

        return summary

    def _extract_top_threats(self, metrics: Dict[str, Any]) -> List[str]:
        top_categories = metrics.get("top_categories", [])
        return [f"{cat} ({count} incidents)" for cat, count in top_categories[:5]]

    def _extract_critical_findings(self, metrics: Dict[str, Any]) -> List[str]:
        findings = []
        critical = metrics.get("critical", 0)
        high = metrics.get("high", 0)
        fp_rate = metrics.get("false_positive_rate", 0)
        closure_rate = metrics.get("closure_rate", 0)

        if critical > 0:
            findings.append(f"{critical} critical severity incidents require executive visibility")
        if high > 5:
            findings.append(f"Elevated volume of high severity incidents ({high}) detected")
        if fp_rate > 25:
            findings.append(f"False positive rate of {fp_rate}% exceeds acceptable threshold")
        if closure_rate < 70:
            findings.append(f"Incident closure rate of {closure_rate}% indicates response capacity constraints")
        if not findings:
            findings.append("No critical findings identified during this period")
        return findings

    def _determine_risk_level(self, metrics: Dict[str, Any]) -> str:
        critical = metrics.get("critical", 0)
        high = metrics.get("high", 0)
        total = metrics.get("total", 1)

        critical_ratio = critical / total if total > 0 else 0
        if critical_ratio > 0.1 or critical > 5:
            return "Critical"
        elif critical > 0 or high > 10:
            return "High"
        elif high > 0:
            return "Medium"
        return "Low"

    def _basic_recommendations(self, metrics: Dict[str, Any]) -> List[str]:
        recs = []
        fp_rate = metrics.get("false_positive_rate", 0)
        closure_rate = metrics.get("closure_rate", 0)
        critical = metrics.get("critical", 0)

        if fp_rate > 20:
            recs.append("Tune detection rules to reduce false positive rate and analyst alert fatigue")
        if closure_rate < 85:
            recs.append("Evaluate analyst staffing levels and triage workflows to improve closure rate")
        if critical > 0:
            recs.append("Conduct root cause analysis on all critical incidents and implement preventive controls")
        recs.append("Continue quarterly review of SOC metrics against industry benchmarks")
        return recs

    def generate(
        self,
        metrics: Dict[str, Any],
        period_label: Optional[str] = None,
        audience: str = "executive",
        max_words: int = 500,
        tone: str = "formal",
        include_metrics: bool = True,
        include_threats: bool = True,
        include_recommendations: bool = True,
    ) -> Dict[str, Any]:

        summary_text = None
        if self.groq.is_configured():
            system_prompt = self._build_system_prompt(audience, tone)
            user_prompt = self._build_user_prompt(metrics, period_label, max_words)
            summary_text = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=max_words * 2)

        if not summary_text:
            summary_text = self._rule_based_summary(metrics, period_label)

        result = {
            "summary": summary_text,
            "risk_level": self._determine_risk_level(metrics),
        }

        if include_threats:
            result["top_threats"] = self._extract_top_threats(metrics)

        result["critical_findings"] = self._extract_critical_findings(metrics)

        if include_recommendations:
            result["recommendations"] = self._basic_recommendations(metrics)
        else:
            result["recommendations"] = []

        return result