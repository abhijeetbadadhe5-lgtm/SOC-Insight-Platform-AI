from typing import List, Dict, Any
from datetime import datetime
from collections import Counter
import logging

logger = logging.getLogger("soc_insight_ai.reports.management_dashboard")


class ManagementDashboardReportBuilder:

    def build_report_data(self, incidents: List[Any], period_start: datetime, period_end: datetime) -> Dict[str, Any]:
        total = len(incidents)
        critical = sum(1 for i in incidents if i.severity == "critical")
        high = sum(1 for i in incidents if i.severity == "high")
        medium = sum(1 for i in incidents if i.severity == "medium")
        low = sum(1 for i in incidents if i.severity == "low")
        false_positives = sum(1 for i in incidents if i.false_positive)
        resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])
        open_count = sum(1 for i in incidents if i.status == "open")
        in_progress = sum(1 for i in incidents if i.status == "in_progress")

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

        team_workload = self._build_team_workload(incidents)
        sla_compliance = self._build_sla_compliance(incidents)
        operational_summary = self._build_operational_summary(total, open_count, in_progress, resolved)

        return {
            "report_type": "management_dashboard",
            "period_start": period_start,
            "period_end": period_end,
            "total_incidents": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "open_count": open_count,
            "in_progress_count": in_progress,
            "false_positive_rate": fp_rate,
            "closure_rate": closure_rate,
            "detection_rate": detection_rate,
            "mttd_hours": mttd,
            "mttr_hours": mttr,
            "posture_score": posture_score,
            "maturity_level": maturity_level,
            "team_workload": team_workload,
            "sla_compliance": sla_compliance,
            "operational_summary": operational_summary,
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

    def _build_team_workload(self, incidents: List[Any]) -> List[Dict]:
        team_data = {}
        for incident in incidents:
            team = incident.assigned_team or "Unassigned"
            if team not in team_data:
                team_data[team] = {"total": 0, "open": 0, "resolved": 0}
            team_data[team]["total"] += 1
            if incident.status == "open":
                team_data[team]["open"] += 1
            if incident.status in ["resolved", "closed"]:
                team_data[team]["resolved"] += 1

        result = [{"team": team, **stats} for team, stats in team_data.items()]
        return sorted(result, key=lambda x: x["total"], reverse=True)

    def _build_sla_compliance(self, incidents: List[Any]) -> Dict[str, Any]:
        with_mttr = [i for i in incidents if i.mttr_hours is not None]
        if not with_mttr:
            return {"total_measured": 0, "within_sla": 0, "compliance_rate": 0}

        within_sla = sum(1 for i in with_mttr if i.mttr_hours <= 4.0)
        return {
            "total_measured": len(with_mttr),
            "within_sla": within_sla,
            "compliance_rate": round((within_sla / len(with_mttr) * 100), 2),
        }

    def _build_operational_summary(self, total: int, open_count: int, in_progress: int, resolved: int) -> str:
        if total == 0:
            return "No incident activity recorded during this period."

        backlog_pct = round((open_count + in_progress) / total * 100, 2)
        return (
            f"Of {total} total incidents, {resolved} have been resolved or closed, while "
            f"{open_count + in_progress} ({backlog_pct}%) remain active in the pipeline."
        )

    def build_management_narrative(self, report_data: Dict[str, Any]) -> str:
        total = report_data["total_incidents"]
        if total == 0:
            return "No operational incident data is available for this period."

        narrative = (
            f"{report_data['operational_summary']} Team SLA compliance stands at "
            f"{report_data['sla_compliance']['compliance_rate']}% based on {report_data['sla_compliance']['total_measured']} "
            f"measured incidents. "
        )

        if report_data["team_workload"]:
            top_team = report_data["team_workload"][0]
            narrative += f"{top_team['team']} carries the highest incident volume with {top_team['total']} assigned incidents. "

        narrative += (
            f"Current operational health reflects a Security Posture Score of {report_data['posture_score']}/100 "
            f"at the '{report_data['maturity_level']}' maturity level."
        )

        return narrative