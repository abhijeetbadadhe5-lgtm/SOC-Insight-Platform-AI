from typing import List, Any, Dict, Optional
from datetime import datetime
import statistics
import logging

logger = logging.getLogger("soc_insight_ai.analytics.metrics_engine")


class MetricsEngine:

    def calculate_mttd(self, incidents: List[Any]) -> Dict[str, Any]:
        values = [
            (i.responded_at - i.detected_at).total_seconds() / 3600
            for i in incidents
            if i.responded_at and i.detected_at and i.responded_at > i.detected_at and not getattr(i, "false_positive", False)
        ]

        if not values:
            return {"avg_hours": 0.0, "median_hours": 0.0, "min_hours": 0.0, "max_hours": 0.0, "p95_hours": 0.0, "sample_size": 0}

        sorted_values = sorted(values)
        p95_index = min(int(len(sorted_values) * 0.95), len(sorted_values) - 1)

        return {
            "avg_hours": round(statistics.mean(values), 2),
            "median_hours": round(statistics.median(values), 2),
            "min_hours": round(min(values), 2),
            "max_hours": round(max(values), 2),
            "p95_hours": round(sorted_values[p95_index], 2),
            "sample_size": len(values),
        }

    def calculate_mttr(self, incidents: List[Any]) -> Dict[str, Any]:
        values = [
            (i.resolved_at - i.detected_at).total_seconds() / 3600
            for i in incidents
            if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at and not getattr(i, "false_positive", False)
        ]

        if not values:
            return {"avg_hours": 0.0, "median_hours": 0.0, "min_hours": 0.0, "max_hours": 0.0, "p95_hours": 0.0, "sample_size": 0}

        sorted_values = sorted(values)
        p95_index = min(int(len(sorted_values) * 0.95), len(sorted_values) - 1)

        return {
            "avg_hours": round(statistics.mean(values), 2),
            "median_hours": round(statistics.median(values), 2),
            "min_hours": round(min(values), 2),
            "max_hours": round(max(values), 2),
            "p95_hours": round(sorted_values[p95_index], 2),
            "sample_size": len(values),
        }

    def calculate_time_to_contain(self, incidents: List[Any]) -> Dict[str, Any]:
        values = [
            (i.contained_at - i.detected_at).total_seconds() / 3600
            for i in incidents
            if getattr(i, "contained_at", None) and i.detected_at and i.contained_at > i.detected_at
        ]

        if not values:
            return {"avg_hours": 0.0, "sample_size": 0}

        return {"avg_hours": round(statistics.mean(values), 2), "sample_size": len(values)}

    def calculate_detection_rate(self, incidents: List[Any]) -> float:
        total = len(incidents)
        if total == 0:
            return 0.0
        false_positives = sum(1 for i in incidents if getattr(i, "false_positive", False))
        return round(((total - false_positives) / total) * 100, 2)

    def calculate_closure_rate(self, incidents: List[Any]) -> float:
        total = len(incidents)
        if total == 0:
            return 0.0
        closed = sum(1 for i in incidents if i.status in ["resolved", "closed"])
        return round((closed / total) * 100, 2)

    def calculate_escalation_rate(self, incidents: List[Any]) -> float:
        total = len(incidents)
        if total == 0:
            return 0.0
        escalated = sum(1 for i in incidents if getattr(i, "escalated", False))
        return round((escalated / total) * 100, 2)

    def calculate_sla_compliance(self, incidents: List[Any], mttr_target_hours: float = 4.0) -> Dict[str, Any]:
        measured = [i for i in incidents if getattr(i, "mttr_hours", None) is not None]
        if not measured:
            return {"total_measured": 0, "within_sla": 0, "compliance_rate": 0.0}

        within_sla = sum(1 for i in measured if i.mttr_hours <= mttr_target_hours)
        return {
            "total_measured": len(measured),
            "within_sla": within_sla,
            "compliance_rate": round((within_sla / len(measured)) * 100, 2),
        }

    def calculate_analyst_workload(self, incidents: List[Any]) -> int:
        total = len(incidents)
        unique_analysts = len(set(i.assigned_analyst for i in incidents if getattr(i, "assigned_analyst", None)))
        if unique_analysts == 0:
            return 0
        return round(total / unique_analysts, 1)

    def calculate_all_core_metrics(self, incidents: List[Any]) -> Dict[str, Any]:
        total = len(incidents)
        mttd = self.calculate_mttd(incidents)
        mttr = self.calculate_mttr(incidents)
        ttc = self.calculate_time_to_contain(incidents)
        detection_rate = self.calculate_detection_rate(incidents)
        closure_rate = self.calculate_closure_rate(incidents)
        escalation_rate = self.calculate_escalation_rate(incidents)
        sla = self.calculate_sla_compliance(incidents)

        return {
            "total_incidents": total,
            "mttd": mttd,
            "mttr": mttr,
            "time_to_contain": ttc,
            "detection_rate": detection_rate,
            "closure_rate": closure_rate,
            "escalation_rate": escalation_rate,
            "sla_compliance": sla,
            "avg_incidents_per_analyst": self.calculate_analyst_workload(incidents),
        }

    def compare_periods(self, current_incidents: List[Any], previous_incidents: List[Any]) -> Dict[str, Any]:
        current_total = len(current_incidents)
        previous_total = len(previous_incidents)

        change_pct = round(((current_total - previous_total) / previous_total * 100), 2) if previous_total > 0 else 0.0

        current_metrics = self.calculate_all_core_metrics(current_incidents)
        previous_metrics = self.calculate_all_core_metrics(previous_incidents)

        return {
            "current_total": current_total,
            "previous_total": previous_total,
            "total_change_pct": change_pct,
            "trend_direction": "up" if change_pct > 0 else ("down" if change_pct < 0 else "stable"),
            "mttd_change_hours": round(current_metrics["mttd"]["avg_hours"] - previous_metrics["mttd"]["avg_hours"], 2),
            "mttr_change_hours": round(current_metrics["mttr"]["avg_hours"] - previous_metrics["mttr"]["avg_hours"], 2),
            "closure_rate_change_pct": round(current_metrics["closure_rate"] - previous_metrics["closure_rate"], 2),
        }