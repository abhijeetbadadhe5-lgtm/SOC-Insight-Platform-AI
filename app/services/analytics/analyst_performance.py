from typing import List, Any, Dict
from collections import defaultdict
import logging

logger = logging.getLogger("soc_insight_ai.analytics.analyst_performance")


class AnalystPerformance:

    def get_analyst_summary(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        analyst_data = defaultdict(lambda: {
            "total_assigned": 0, "resolved": 0, "closed": 0, "open": 0, "in_progress": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "false_positives": 0, "true_positives": 0, "escalated": 0,
            "mttr_values": [], "mttd_values": [],
        })

        for incident in incidents:
            analyst = getattr(incident, "assigned_analyst", None)
            if not analyst:
                continue

            data = analyst_data[analyst]
            data["total_assigned"] += 1

            if incident.status == "resolved":
                data["resolved"] += 1
            elif incident.status == "closed":
                data["closed"] += 1
            elif incident.status == "open":
                data["open"] += 1
            elif incident.status == "in_progress":
                data["in_progress"] += 1

            if incident.severity in data:
                data[incident.severity] += 1

            if getattr(incident, "false_positive", False):
                data["false_positives"] += 1
            else:
                data["true_positives"] += 1

            if getattr(incident, "escalated", False):
                data["escalated"] += 1

            if getattr(incident, "mttr_hours", None) is not None:
                data["mttr_values"].append(incident.mttr_hours)
            if getattr(incident, "mttd_hours", None) is not None:
                data["mttd_values"].append(incident.mttd_hours)

        result = []
        for analyst, data in analyst_data.items():
            total = data["total_assigned"]
            resolved_total = data["resolved"] + data["closed"]
            resolution_rate = round((resolved_total / total * 100), 2) if total > 0 else 0
            fp_rate = round((data["false_positives"] / total * 100), 2) if total > 0 else 0
            escalation_rate = round((data["escalated"] / total * 100), 2) if total > 0 else 0
            avg_mttr = round(sum(data["mttr_values"]) / len(data["mttr_values"]), 2) if data["mttr_values"] else None
            avg_mttd = round(sum(data["mttd_values"]) / len(data["mttd_values"]), 2) if data["mttd_values"] else None

            efficiency_score = self._calculate_efficiency_score(resolution_rate, fp_rate, avg_mttr)

            result.append({
                "analyst": analyst,
                "total_assigned": total,
                "resolved": data["resolved"],
                "closed": data["closed"],
                "open": data["open"],
                "in_progress": data["in_progress"],
                "critical_handled": data["critical"],
                "high_handled": data["high"],
                "medium_handled": data["medium"],
                "low_handled": data["low"],
                "false_positives": data["false_positives"],
                "true_positives": data["true_positives"],
                "escalated": data["escalated"],
                "resolution_rate": resolution_rate,
                "false_positive_rate": fp_rate,
                "escalation_rate": escalation_rate,
                "avg_mttr_hours": avg_mttr,
                "avg_mttd_hours": avg_mttd,
                "efficiency_score": efficiency_score,
                "performance_grade": self._score_to_grade(efficiency_score),
            })

        return sorted(result, key=lambda x: x["total_assigned"], reverse=True)

    def _calculate_efficiency_score(self, resolution_rate: float, fp_rate: float, avg_mttr: float) -> int:
        score = resolution_rate * 0.5
        score += max(0, 100 - fp_rate * 2) * 0.25
        if avg_mttr is not None:
            score += max(0, 100 - avg_mttr * 5) * 0.25
        else:
            score += 50 * 0.25
        return min(100, int(score))

    def _score_to_grade(self, score: int) -> str:
        if score >= 90:
            return "A"
        elif score >= 75:
            return "B"
        elif score >= 60:
            return "C"
        elif score >= 40:
            return "D"
        return "F"

    def get_leaderboard(self, incidents: List[Any], top_n: int = 10) -> List[Dict[str, Any]]:
        summary = self.get_analyst_summary(incidents)
        ranked = sorted(summary, key=lambda x: x["efficiency_score"], reverse=True)

        for idx, entry in enumerate(ranked[:top_n], start=1):
            entry["rank"] = idx

        return ranked[:top_n]

    def get_team_averages(self, incidents: List[Any]) -> Dict[str, Any]:
        summary = self.get_analyst_summary(incidents)
        if not summary:
            return {
                "avg_resolution_rate": 0, "avg_false_positive_rate": 0,
                "avg_efficiency_score": 0, "avg_mttr_hours": None,
            }

        resolution_rates = [a["resolution_rate"] for a in summary]
        fp_rates = [a["false_positive_rate"] for a in summary]
        efficiency_scores = [a["efficiency_score"] for a in summary]
        mttr_values = [a["avg_mttr_hours"] for a in summary if a["avg_mttr_hours"] is not None]

        return {
            "avg_resolution_rate": round(sum(resolution_rates) / len(resolution_rates), 2),
            "avg_false_positive_rate": round(sum(fp_rates) / len(fp_rates), 2),
            "avg_efficiency_score": round(sum(efficiency_scores) / len(efficiency_scores), 2),
            "avg_mttr_hours": round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else None,
        }

    def identify_overloaded_analysts(self, incidents: List[Any], threshold_multiplier: float = 1.5) -> List[str]:
        summary = self.get_analyst_summary(incidents)
        if not summary:
            return []

        avg_workload = sum(a["total_assigned"] for a in summary) / len(summary)
        threshold = avg_workload * threshold_multiplier

        return [a["analyst"] for a in summary if a["total_assigned"] > threshold]

    def identify_top_performers(self, incidents: List[Any], min_assigned: int = 5) -> List[Dict[str, Any]]:
        summary = self.get_analyst_summary(incidents)
        eligible = [a for a in summary if a["total_assigned"] >= min_assigned]
        return sorted(eligible, key=lambda x: x["efficiency_score"], reverse=True)[:5]

    def get_workload_distribution_chart(self, incidents: List[Any]) -> Dict[str, Any]:
        summary = self.get_analyst_summary(incidents)
        return {
            "labels": [a["analyst"] for a in summary],
            "total_assigned": [a["total_assigned"] for a in summary],
            "resolved": [a["resolved"] + a["closed"] for a in summary],
            "efficiency_scores": [a["efficiency_score"] for a in summary],
        }