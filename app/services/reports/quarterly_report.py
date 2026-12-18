from typing import List, Dict, Any
from datetime import datetime, timedelta
import logging

logger = logging.getLogger("soc_insight_ai.reports.quarterly")


class QuarterlyReportBuilder:

    def build_report_data(self, incidents: List[Any], period_start: datetime, period_end: datetime) -> Dict[str, Any]:
        total = len(incidents)
        critical = sum(1 for i in incidents if i.severity == "critical")
        high = sum(1 for i in incidents if i.severity == "high")
        medium = sum(1 for i in incidents if i.severity == "medium")
        low = sum(1 for i in incidents if i.severity == "low")
        false_positives = sum(1 for i in incidents if i.false_positive)
        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])

        fp_rate = round((false_positives / total * 100) if total > 0 else 0, 2)
        closure_rate = round((resolved / total * 100) if total > 0 else 0, 2)
        detection_rate = round(100 - fp_rate, 2)

        mttd_values = [
            (i.responded_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.responded_at and i.detected_at and i.responded_at > i.detected_at
        ]
        mttr_values = [
            (i.resolved_at - i.detected_at).total_seconds() / 3600
            for i in incidents if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at
        ]
        mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0
        mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0

        posture_score = min(100, int(detection_rate * 0.3 + closure_rate * 0.3 + max(0, 100 - mttr * 4) * 0.4))
        maturity_level = self._maturity_from_score(posture_score)

        monthly_breakdown = self._build_monthly_breakdown(incidents, period_start, period_end)

        return {
            "report_type": "quarterly_ir",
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
            "monthly_breakdown": monthly_breakdown,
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

    def _build_monthly_breakdown(self, incidents: List[Any], period_start: datetime, period_end: datetime) -> List[Dict]:
        months = {}
        current = period_start.replace(day=1)
        while current <= period_end:
            key = current.strftime("%Y-%m")
            months[key] = {"month": current.strftime("%B %Y"), "total": 0, "critical": 0, "high": 0}
            if current.month == 12:
                current = current.replace(year=current.year + 1, month=1)
            else:
                current = current.replace(month=current.month + 1)

        for incident in incidents:
            if not incident.detected_at:
                continue
            key = incident.detected_at.strftime("%Y-%m")
            if key in months:
                months[key]["total"] += 1
                if incident.severity == "critical":
                    months[key]["critical"] += 1
                elif incident.severity == "high":
                    months[key]["high"] += 1

        return list(months.values())

    def build_incident_response_narrative(self, report_data: Dict[str, Any]) -> str:
        total = report_data["total_incidents"]
        if total == 0:
            return "No security incidents were recorded during this quarter."

        return (
            f"During this quarter, the SOC processed {total} incidents across {len(report_data['monthly_breakdown'])} months. "
            f"The team achieved a {report_data['closure_rate']}% closure rate with an average response time of "
            f"{report_data['mttr_hours']} hours. {report_data['critical']} critical and {report_data['high']} high-severity "
            f"incidents required priority attention. The quarter's Security Posture Score of {report_data['posture_score']}/100 "
            f"reflects a '{report_data['maturity_level']}' SOC maturity level."
        )