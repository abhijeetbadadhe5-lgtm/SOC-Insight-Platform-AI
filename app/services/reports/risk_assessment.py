from typing import List, Dict, Any
from datetime import datetime
from collections import Counter
import logging

logger = logging.getLogger("soc_insight_ai.reports.risk_assessment")


class RiskAssessmentReportBuilder:

    SEVERITY_WEIGHTS = {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 1.5, "info": 0.5}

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

        overall_risk_score = self._calculate_risk_score(incidents)
        risk_level = self._risk_level_from_score(overall_risk_score)
        risk_by_category = self._build_risk_by_category(incidents)
        top_risk_assets = self._build_top_risk_assets(incidents)
        unresolved_critical = [i for i in incidents if i.severity == "critical" and i.status in ["open", "in_progress"]]

        return {
            "report_type": "risk_assessment",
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
            "overall_risk_score": overall_risk_score,
            "risk_level": risk_level,
            "risk_by_category": risk_by_category,
            "top_risk_assets": top_risk_assets,
            "unresolved_critical_count": len(unresolved_critical),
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

    def _calculate_risk_score(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        total_weight = sum(self.SEVERITY_WEIGHTS.get(i.severity, 4.0) for i in incidents)
        max_possible = len(incidents) * 10.0
        breach_factor = sum(3.0 for i in incidents if i.data_breach)
        score = (total_weight / max_possible * 7) + min(3.0, breach_factor / max(1, len(incidents)))
        return round(min(10.0, score), 2)

    def _risk_level_from_score(self, score: float) -> str:
        if score >= 7.5:
            return "Critical"
        elif score >= 5.5:
            return "High"
        elif score >= 3.0:
            return "Medium"
        return "Low"

    def _build_risk_by_category(self, incidents: List[Any]) -> List[Dict]:
        category_data = {}
        for incident in incidents:
            cat = incident.attack_category or "Other"
            if cat not in category_data:
                category_data[cat] = {"count": 0, "weight_sum": 0.0}
            category_data[cat]["count"] += 1
            category_data[cat]["weight_sum"] += self.SEVERITY_WEIGHTS.get(incident.severity, 4.0)

        result = []
        for cat, stats in category_data.items():
            avg_risk = round(stats["weight_sum"] / stats["count"], 2) if stats["count"] > 0 else 0
            result.append({"category": cat, "incident_count": stats["count"], "avg_risk_weight": avg_risk})

        return sorted(result, key=lambda x: x["avg_risk_weight"] * x["incident_count"], reverse=True)[:15]

    def _build_top_risk_assets(self, incidents: List[Any]) -> List[Dict]:
        asset_data = {}
        for incident in incidents:
            host = incident.affected_host
            if not host:
                continue
            if host not in asset_data:
                asset_data[host] = {"incident_count": 0, "critical_count": 0, "high_count": 0}
            asset_data[host]["incident_count"] += 1
            if incident.severity == "critical":
                asset_data[host]["critical_count"] += 1
            elif incident.severity == "high":
                asset_data[host]["high_count"] += 1

        result = [{"asset": host, **stats} for host, stats in asset_data.items()]
        return sorted(result, key=lambda x: (x["critical_count"], x["high_count"], x["incident_count"]), reverse=True)[:15]

    def build_risk_narrative(self, report_data: Dict[str, Any]) -> str:
        total = report_data["total_incidents"]
        if total == 0:
            return "No security incidents were recorded during this period, resulting in a minimal risk profile."

        narrative = (
            f"Risk assessment of {total} incidents during this period yields an overall risk score of "
            f"{report_data['overall_risk_score']}/10, classifying the organization's risk posture as "
            f"'{report_data['risk_level']}'. "
        )

        if report_data["unresolved_critical_count"] > 0:
            narrative += (
                f"{report_data['unresolved_critical_count']} critical-severity incidents remain unresolved "
                f"and represent immediate risk exposure requiring escalated remediation. "
            )

        if report_data["risk_by_category"]:
            top_risk_cat = report_data["risk_by_category"][0]
            narrative += (
                f"The highest-risk attack category is {top_risk_cat['category']}, with an average severity "
                f"weight of {top_risk_cat['avg_risk_weight']} across {top_risk_cat['incident_count']} incidents. "
            )

        narrative += (
            "Prioritized remediation of high-risk categories and assets is recommended to reduce overall "
            "organizational risk exposure."
        )

        return narrative