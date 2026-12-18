from typing import List, Dict, Any
from datetime import datetime
from collections import Counter
import logging

logger = logging.getLogger("soc_insight_ai.reports.executive")


class ExecutiveReportBuilder:

    def build_report_data(self, incidents: List[Any], period_start: datetime, period_end: datetime) -> Dict[str, Any]:
        total = len(incidents)
        critical = sum(1 for i in incidents if i.severity == "critical")
        high = sum(1 for i in incidents if i.severity == "high")
        medium = sum(1 for i in incidents if i.severity == "medium")
        low = sum(1 for i in incidents if i.severity == "low")
        false_positives = sum(1 for i in incidents if i.false_positive)
        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])
        data_breaches = sum(1 for i in incidents if i.data_breach)

        fp_rate = round((false_positives / total * 100) if total > 0 else 0, 2)
        closure_rate = round((resolved / total * 100) if total > 0 else 0, 2)
        detection_rate = round(100 - fp_rate, 2)

        mttr_values = [
            (i.resolved_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at
        ]
        mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0
        mttd_values = [
            (i.responded_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.responded_at and i.detected_at and i.responded_at > i.detected_at
        ]
        mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0

        posture_score = min(100, int(detection_rate * 0.3 + closure_rate * 0.3 + max(0, 100 - mttr * 4) * 0.4))
        maturity_level = self._maturity_from_score(posture_score)

        business_risk_summary = self._build_business_risk_summary(incidents, data_breaches, critical)
        key_highlights = self._build_key_highlights(incidents, total, closure_rate, posture_score)

        return {
            "report_type": "executive_security",
            "period_start": period_start,
            "period_end": period_end,
            "total_incidents": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "false_positive_rate": fp_rate,
            "closure_rate": closure_rate,
            "detection_rate": detection_rate,
            "mttd_hours": mttd,
            "mttr_hours": mttr,
            "posture_score": posture_score,
            "maturity_level": maturity_level,
            "data_breach_count": data_breaches,
            "business_risk_summary": business_risk_summary,
            "key_highlights": key_highlights,
            "incidents": incidents,
        }

    def _maturity_from_score(self, score: int) -> str:
        if score >= 81:
            return "Optimizing"
        elif score >= 61:
            return "Managed"
        elif score >= 41:
            return "Defined"
        elif score >= 21:
            return "Developing"
        return "Initial"

    def _build_business_risk_summary(self, incidents: List[Any], data_breaches: int, critical: int) -> str:
        if data_breaches > 0:
            return f"{data_breaches} incident(s) involved confirmed or suspected data exposure, warranting legal and regulatory review."
        if critical > 5:
            return f"Elevated critical incident volume ({critical}) indicates heightened business risk requiring continued investment in defensive capabilities."
        if critical > 0:
            return f"{critical} critical incident(s) were identified and addressed without confirmed data exposure."
        return "No critical security events or data exposure incidents were identified during this period."

    def _build_key_highlights(self, incidents: List[Any], total: int, closure_rate: float, posture_score: int) -> List[str]:
        highlights = []
        categories = Counter(i.attack_category or "Other" for i in incidents)
        top_category = categories.most_common(1)[0] if categories else None

        highlights.append(f"{total} total security incidents processed during the period")
        if top_category:
            highlights.append(f"{top_category[0]} was the most frequently observed attack category ({top_category[1]} incidents)")
        highlights.append(f"{closure_rate}% of all incidents were successfully closed")
        highlights.append(f"Current Security Posture Score: {posture_score}/100")

        return highlights

    def build_executive_narrative(self, report_data: Dict[str, Any]) -> str:
        total = report_data["total_incidents"]
        if total == 0:
            return "No security incidents were recorded during this reporting period. The organization's risk exposure remains minimal."

        return (
            f"This executive report covers {total} security incidents managed by the Security Operations Center "
            f"during the reporting period. {report_data['business_risk_summary']} "
            f"The team achieved a {report_data['closure_rate']}% incident closure rate, and the organization's "
            f"current Security Posture Score is {report_data['posture_score']}/100 "
            f"('{report_data['maturity_level']}' maturity level). "
            f"Continued investment in detection engineering, analyst capacity, and threat intelligence integration "
            f"is recommended to sustain and improve this security posture."
        )