from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func, case
import re
import logging

from app.services.ai.groq_client import GroqClient

logger = logging.getLogger("soc_insight_ai.ai.nl_query_engine")


class NLQueryEngine:

    INTENT_PATTERNS = {
        "generate_report": [r"generate.*report", r"create.*report", r"produce.*report", r"\d+.month.*report", r"quarterly report", r"half.?yearly report"],
        "show_incidents": [r"show.*incident", r"list.*incident", r"find.*incident", r"display.*incident", r"show.*alert"],
        "detection_efficiency": [r"detection efficien", r"detection rate", r"how (good|well).*detect"],
        "response_efficiency": [r"response efficien", r"response time", r"mttr", r"how (fast|quick).*respond"],
        "false_positive_recommendations": [r"reduce false positive", r"false positive rate", r"recommendations.*false positive"],
        "severity_breakdown": [r"severity (breakdown|distribution)", r"how many (critical|high|medium|low)"],
        "analyst_performance": [r"analyst performance", r"who.*best analyst", r"analyst.*resolution"],
        "mitre_coverage": [r"mitre", r"att&ck", r"attack technique", r"tactic coverage"],
        "trend_analysis": [r"trend", r"compare.*month", r"increase|decrease"],
        "maturity_score": [r"maturity score", r"soc maturity", r"how mature"],
        "posture_score": [r"posture score", r"security posture"],
        "compliance": [r"compliance", r"nist", r"iso 27001", r"cis control"],
        "general": [],
    }

    def __init__(self, db_session: Session):
        self.db = db_session
        self.groq = GroqClient()

    def _classify_intent(self, query: str) -> str:
        query_lower = query.lower()
        for intent, patterns in self.INTENT_PATTERNS.items():
            if intent == "general":
                continue
            for pattern in patterns:
                if re.search(pattern, query_lower):
                    return intent
        return "general"

    def _extract_time_period(self, query: str) -> Optional[int]:
        query_lower = query.lower()
        match = re.search(r"(\d+)\s*[-\s]?month", query_lower)
        if match:
            return int(match.group(1))
        if "quarter" in query_lower or "3 month" in query_lower:
            return 3
        if "half" in query_lower or "6 month" in query_lower:
            return 6
        if "year" in query_lower:
            return 12
        if "week" in query_lower:
            return 1
        return None

    def _extract_attack_category(self, query: str) -> Optional[str]:
        from app.config import ATTACK_CATEGORIES
        query_lower = query.lower()
        for category in ATTACK_CATEGORIES:
            if category.lower() in query_lower:
                return category
        return None

    def _extract_severity(self, query: str) -> Optional[str]:
        query_lower = query.lower()
        for sev in ["critical", "high", "medium", "low"]:
            if sev in query_lower:
                return sev
        return None

    def _handle_generate_report(self, query: str, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        months = self._extract_time_period(query) or 3
        report_type = "halfyearly_soc" if months >= 6 else "quarterly_ir"

        answer = (
            f"I can generate a {months}-month report for you. Based on your request, "
            f"this would be a '{report_type.replace('_', ' ').title()}' report. "
            f"Use the /api/v1/reports/generate endpoint with report_type='{report_type}' "
            f"and period_type='{'halfyearly' if months >= 6 else 'quarterly'}' to create this report."
        )

        return {
            "answer": answer,
            "data": {"suggested_report_type": report_type, "suggested_period_months": months},
            "suggestions": ["What format would you like — PDF, DOCX, or Excel?", "Should I include AI executive summary and recommendations?"],
        }

    def _handle_show_incidents(self, query: str, date_from: datetime, date_to: datetime, max_results: int) -> Dict[str, Any]:
        from app.models.incident import Incident

        category = self._extract_attack_category(query)
        severity = self._extract_severity(query)

        q = self.db.query(Incident).filter(Incident.detected_at.between(date_from, date_to))
        if category:
            q = q.filter(Incident.attack_category == category)
        if severity:
            q = q.filter(Incident.severity == severity)

        total = q.count()
        incidents = q.order_by(Incident.detected_at.desc()).limit(max_results).all()

        filter_desc = []
        if category:
            filter_desc.append(f"category '{category}'")
        if severity:
            filter_desc.append(f"severity '{severity}'")
        filter_text = " with " + " and ".join(filter_desc) if filter_desc else ""

        answer = f"Found {total} incidents{filter_text} in the selected period. Showing the {min(max_results, total)} most recent."

        return {
            "answer": answer,
            "data": {
                "total": total,
                "incidents": [
                    {
                        "incident_id": i.incident_id,
                        "title": i.title,
                        "severity": i.severity,
                        "status": i.status,
                        "attack_category": i.attack_category,
                        "detected_at": i.detected_at.isoformat() if i.detected_at else None,
                    }
                    for i in incidents
                ],
            },
        }

    def _handle_detection_efficiency(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.models.incident import Incident

        incidents = (
            self.db.query(Incident.detected_at, Incident.responded_at, Incident.false_positive)
            .filter(Incident.detected_at.between(date_from, date_to))
            .all()
        )
        total = len(incidents)

        if total == 0:
            return {"answer": "No incident data is available for the selected period to calculate detection efficiency.", "data": {}}

        false_positives = sum(1 for i in incidents if i.false_positive)
        detection_rate = round(((total - false_positives) / total * 100), 2)

        mttd_values = [
            (i.responded_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.responded_at and i.detected_at and i.responded_at > i.detected_at
        ]
        avg_mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else None

        answer = (
            f"Your current detection efficiency is {detection_rate}%, based on {total} total incidents "
            f"with {false_positives} false positives. "
        )
        if avg_mttd is not None:
            answer += f"The average time to detect (MTTD) is {avg_mttd} hours."

        return {
            "answer": answer,
            "data": {"detection_rate": detection_rate, "total_incidents": total, "false_positives": false_positives, "avg_mttd_hours": avg_mttd},
        }

    def _handle_response_efficiency(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.models.incident import Incident

        incidents = (
            self.db.query(Incident.detected_at, Incident.resolved_at, Incident.status)
            .filter(
                Incident.detected_at.between(date_from, date_to),
                Incident.false_positive == False,
            )
            .all()
        )
        total = len(incidents)

        if total == 0:
            return {"answer": "No incident data is available for the selected period to calculate response efficiency.", "data": {}}

        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])
        closure_rate = round((resolved / total * 100), 2)

        mttr_values = [
            (i.resolved_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at
        ]
        avg_mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else None

        answer = f"Your incident closure rate is {closure_rate}% ({resolved} of {total} resolved). "
        if avg_mttr is not None:
            answer += f"The average time to respond (MTTR) is {avg_mttr} hours."

        return {
            "answer": answer,
            "data": {"closure_rate": closure_rate, "total_incidents": total, "resolved": resolved, "avg_mttr_hours": avg_mttr},
        }

    def _handle_false_positive_recommendations(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.services.ai.remediation_engine import RemediationEngine
        from app.models.incident import Incident

        incidents = self.db.query(
            Incident.attack_category,
            Incident.mitre_technique_id,
            Incident.false_positive,
            Incident.status,
        ).filter(
            Incident.detected_at.between(date_from, date_to),
            Incident.false_positive == True,
        ).all()

        engine = RemediationEngine()
        result = engine.generate(incidents=incidents, focus="detection", priority="high")

        total_fp = len(incidents)
        recommendations_text = "; ".join(r["title"] for r in result.get("critical_actions", [])[:3])

        answer = (
            f"You have {total_fp} false positive incidents in this period. "
            f"Recommendations to reduce them: {recommendations_text or 'tune detection rules and review alert thresholds'}."
        )

        return {
            "answer": answer,
            "data": {"false_positive_count": total_fp, "recommendations": result.get("critical_actions", [])},
        }

    def _handle_severity_breakdown(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.models.incident import Incident

        results = (
            self.db.query(Incident.severity, func.count(Incident.id).label("count"))
            .filter(Incident.detected_at.between(date_from, date_to))
            .group_by(Incident.severity)
            .all()
        )

        breakdown = {r.severity: r.count for r in results}
        total = sum(breakdown.values())

        answer = f"Severity breakdown for {total} total incidents: " + ", ".join(
            f"{sev}: {count}" for sev, count in breakdown.items()
        )

        return {"answer": answer, "data": {"total": total, "breakdown": breakdown}}

    def _handle_maturity_score(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.services.ai.maturity_assessor import MaturityAssessor
        from app.models.incident import Incident

        incidents = (
            self.db.query(Incident.false_positive, Incident.status)
            .filter(Incident.detected_at.between(date_from, date_to))
            .all()
        )
        total = len(incidents)

        if total == 0:
            return {"answer": "Insufficient data to calculate a SOC maturity score for this period.", "data": {}}

        false_positives = sum(1 for i in incidents if i.false_positive)
        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])

        metrics = {
            "total": total,
            "false_positive_rate": round((false_positives / total * 100), 2),
            "closure_rate": round((resolved / total * 100), 2),
            "top_categories": [],
        }

        assessor = MaturityAssessor()
        result = assessor.assess(metrics, include_roadmap=False, include_benchmarks=False)

        answer = (
            f"Your current SOC maturity score is {result['overall_maturity_score']}/100, "
            f"placing you at the '{result['overall_maturity_level']}' maturity level."
        )

        return {"answer": answer, "data": {"maturity_score": result["overall_maturity_score"], "maturity_level": result["overall_maturity_level"]}}

    def _handle_general(self, query: str, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        from app.models.incident import Incident

        total = self.db.query(Incident).filter(Incident.detected_at.between(date_from, date_to)).count()

        if self.groq.is_configured():
            system_prompt = (
                "You are a helpful SOC analytics assistant. Answer the user's question about security operations "
                "concisely and factually. If you don't have specific data, suggest what data they should check."
            )
            user_prompt = f"User question: {query}\n\nContext: There are {total} incidents in the selected date range."
            ai_answer = self.groq.chat_completion(system_prompt, user_prompt, max_tokens=300)
            if ai_answer:
                return {"answer": ai_answer, "data": {"total_incidents_in_range": total}}

        return {
            "answer": (
                f"I found {total} incidents in the selected date range. "
                f"Could you clarify what specific metric or insight you're looking for? "
                f"For example, you can ask about detection efficiency, severity breakdown, or specific attack categories."
            ),
            "data": {"total_incidents_in_range": total},
        }

    def _build_suggestions(self, intent: str) -> List[str]:
        suggestion_map = {
            "generate_report": ["Show me last quarter's incident trends", "What is our current SOC maturity score?"],
            "show_incidents": ["What is our detection efficiency?", "Show me critical incidents only"],
            "detection_efficiency": ["What is our response efficiency?", "Provide recommendations to reduce false positives"],
            "response_efficiency": ["What is our detection efficiency?", "Which analyst has the highest resolution rate?"],
            "false_positive_recommendations": ["Show me our detection efficiency", "Generate a quarterly SOC report"],
        }
        return suggestion_map.get(intent, ["Generate a 6-month SOC report", "Show our current security posture score"])

    def process_query(
        self,
        query: str,
        date_from: datetime,
        date_to: datetime,
        max_results: int = 20,
        include_chart_data: bool = False,
    ) -> Dict[str, Any]:

        intent = self._classify_intent(query)

        handlers = {
            "generate_report": lambda: self._handle_generate_report(query, date_from, date_to),
            "show_incidents": lambda: self._handle_show_incidents(query, date_from, date_to, max_results),
            "detection_efficiency": lambda: self._handle_detection_efficiency(date_from, date_to),
            "response_efficiency": lambda: self._handle_response_efficiency(date_from, date_to),
            "false_positive_recommendations": lambda: self._handle_false_positive_recommendations(date_from, date_to),
            "severity_breakdown": lambda: self._handle_severity_breakdown(date_from, date_to),
            "maturity_score": lambda: self._handle_maturity_score(date_from, date_to),
            "general": lambda: self._handle_general(query, date_from, date_to),
        }

        handler = handlers.get(intent, handlers["general"])

        try:
            result = handler()
        except Exception as e:
            logger.error(f"NL query handler failed for intent '{intent}': {e}")
            result = {"answer": "I encountered an error processing your query. Please try rephrasing it.", "data": {}}

        result["intent"] = intent
        result["suggestions"] = self._build_suggestions(intent)

        return result