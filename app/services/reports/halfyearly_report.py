from typing import List, Dict, Any
from datetime import datetime
from collections import Counter
import logging

logger = logging.getLogger("soc_insight_ai.reports.halfyearly")


class HalfYearlyReportBuilder:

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

        analyst_performance = self._build_analyst_performance(incidents)
        category_trends = self._build_category_trends(incidents)
        efficacy_metrics = self._build_efficacy_metrics(incidents)

        return {
            "report_type": "halfyearly_soc",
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
            "analyst_performance": analyst_performance,
            "category_trends": category_trends,
            "efficacy_metrics": efficacy_metrics,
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

    def _build_analyst_performance(self, incidents: List[Any]) -> List[Dict]:
        analyst_data = {}
        for incident in incidents:
            analyst = incident.assigned_analyst
            if not analyst:
                continue
            if analyst not in analyst_data:
                analyst_data[analyst] = {"total": 0, "resolved": 0, "false_positives": 0}
            analyst_data[analyst]["total"] += 1
            if incident.status in ["resolved", "closed"]:
                analyst_data[analyst]["resolved"] += 1
            if incident.false_positive:
                analyst_data[analyst]["false_positives"] += 1

        result = []
        for analyst, stats in analyst_data.items():
            resolution_rate = round((stats["resolved"] / stats["total"] * 100), 2) if stats["total"] > 0 else 0
            result.append({
                "analyst": analyst,
                "total_assigned": stats["total"],
                "resolved": stats["resolved"],
                "resolution_rate": resolution_rate,
                "false_positives": stats["false_positives"],
            })

        return sorted(result, key=lambda x: x["total_assigned"], reverse=True)[:15]

    def _build_category_trends(self, incidents: List[Any]) -> List[Dict]:
        categories = Counter(i.attack_category or "Other" for i in incidents)
        total = len(incidents) or 1
        return [
            {"category": cat, "count": count, "percentage": round(count / total * 100, 2)}
            for cat, count in categories.most_common(15)
        ]

    def _build_efficacy_metrics(self, incidents: List[Any]) -> Dict[str, Any]:
        escalated = sum(1 for i in incidents if i.escalated)
        data_breaches = sum(1 for i in incidents if i.data_breach)
        unpatched = sum(1 for i in incidents if i.requires_patching)
        total = len(incidents) or 1

        return {
            "escalation_rate": round(escalated / total * 100, 2),
            "data_breach_count": data_breaches,
            "unpatched_vulnerability_incidents": unpatched,
            "sla_incidents_within_target": sum(
                1 for i in incidents
                if i.mttr_hours is not None and i.mttr_hours <= 4.0
            ),
        }

    def build_soc_efficacy_narrative(self, report_data: Dict[str, Any]) -> str:
        total = report_data["total_incidents"]
        if total == 0:
            return "No security incidents were recorded during this half-year period."

        top_analyst = report_data["analyst_performance"][0] if report_data["analyst_performance"] else None
        top_category = report_data["category_trends"][0] if report_data["category_trends"] else None

        narrative = (
            f"Over this half-year period, the SOC handled {total} incidents with a closure rate of "
            f"{report_data['closure_rate']}% and an average MTTR of {report_data['mttr_hours']} hours. "
        )

        if top_category:
            narrative += f"The most prevalent attack category was {top_category['category']}, accounting for {top_category['percentage']}% of all incidents. "

        if top_analyst:
            narrative += f"{top_analyst['analyst']} handled the highest incident volume ({top_analyst['total_assigned']} incidents) with a {top_analyst['resolution_rate']}% resolution rate. "

        narrative += (
            f"The overall SOC efficacy score stands at {report_data['posture_score']}/100, "
            f"corresponding to a '{report_data['maturity_level']}' maturity classification."
        )

        return narrative