from typing import List, Any, Dict
from collections import Counter
import logging

logger = logging.getLogger("soc_insight_ai.analytics.severity_analyzer")


class SeverityAnalyzer:

    SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
    SEVERITY_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1.5, "info": 0.5}
    SEVERITY_COLORS = {
        "critical": "#FF0040", "high": "#FF6B35", "medium": "#FFD700",
        "low": "#00BFFF", "info": "#9B59B6",
    }

    def get_distribution(self, incidents: List[Any]) -> Dict[str, Any]:
        total = len(incidents)
        counts = Counter(i.severity for i in incidents)

        distribution = {}
        for level in self.SEVERITY_ORDER:
            count = counts.get(level, 0)
            distribution[level] = {
                "count": count,
                "percentage": round((count / total * 100) if total > 0 else 0, 2),
                "color": self.SEVERITY_COLORS[level],
            }

        return {"total": total, "distribution": distribution}

    def get_chart_data(self, incidents: List[Any]) -> Dict[str, Any]:
        dist = self.get_distribution(incidents)
        return {
            "labels": [level.capitalize() for level in self.SEVERITY_ORDER],
            "values": [dist["distribution"][level]["count"] for level in self.SEVERITY_ORDER],
            "colors": [self.SEVERITY_COLORS[level] for level in self.SEVERITY_ORDER],
        }

    def calculate_weighted_severity_score(self, incidents: List[Any]) -> float:
        if not incidents:
            return 0.0
        total_weight = sum(self.SEVERITY_WEIGHTS.get(i.severity, 4) for i in incidents)
        max_possible = len(incidents) * self.SEVERITY_WEIGHTS["critical"]
        return round((total_weight / max_possible) * 100, 2) if max_possible > 0 else 0.0

    def get_severity_by_category(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        category_data = {}
        for incident in incidents:
            category = incident.attack_category or "Other"
            if category not in category_data:
                category_data[category] = {level: 0 for level in self.SEVERITY_ORDER}
            category_data[category][incident.severity] = category_data[category].get(incident.severity, 0) + 1

        result = []
        for category, severities in category_data.items():
            total = sum(severities.values())
            result.append({"category": category, "total": total, **severities})

        return sorted(result, key=lambda x: x["total"], reverse=True)

    def get_severity_trend_classification(self, current_incidents: List[Any], previous_incidents: List[Any]) -> str:
        current_score = self.calculate_weighted_severity_score(current_incidents)
        previous_score = self.calculate_weighted_severity_score(previous_incidents)

        diff = current_score - previous_score
        if diff > 5:
            return "Worsening"
        elif diff < -5:
            return "Improving"
        return "Stable"

    def get_high_severity_incidents(self, incidents: List[Any]) -> List[Any]:
        return [i for i in incidents if i.severity in ["critical", "high"]]

    def get_critical_unresolved(self, incidents: List[Any]) -> List[Any]:
        return [i for i in incidents if i.severity == "critical" and i.status in ["open", "in_progress"]]

    def severity_to_priority(self, severity: str) -> int:
        priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
        return priority_map.get(severity, 3)

    def get_severity_summary_text(self, incidents: List[Any]) -> str:
        dist = self.get_distribution(incidents)
        total = dist["total"]
        if total == 0:
            return "No incidents recorded in this period."

        critical = dist["distribution"]["critical"]["count"]
        high = dist["distribution"]["high"]["count"]

        return (
            f"Of {total} total incidents, {critical} were critical severity and {high} were high severity, "
            f"representing {round((critical + high) / total * 100, 1)}% of all activity requiring elevated attention."
        )