from typing import List, Any, Dict
from collections import Counter, defaultdict
import logging

logger = logging.getLogger("soc_insight_ai.analytics.false_positive_engine")


class FalsePositiveEngine:

    def calculate_fp_tp_rates(self, incidents: List[Any]) -> Dict[str, Any]:
        total = len(incidents)
        if total == 0:
            return {"total": 0, "false_positives": 0, "true_positives": 0, "fp_rate": 0.0, "tp_rate": 0.0}

        false_positives = sum(1 for i in incidents if getattr(i, "false_positive", False))
        true_positives = total - false_positives

        return {
            "total": total,
            "false_positives": false_positives,
            "true_positives": true_positives,
            "fp_rate": round((false_positives / total) * 100, 2),
            "tp_rate": round((true_positives / total) * 100, 2),
        }

    def get_fp_by_category(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        category_data = defaultdict(lambda: {"total": 0, "false_positives": 0})

        for incident in incidents:
            category = incident.attack_category or "Other"
            category_data[category]["total"] += 1
            if getattr(incident, "false_positive", False):
                category_data[category]["false_positives"] += 1

        result = []
        for category, data in category_data.items():
            fp_rate = round((data["false_positives"] / data["total"] * 100) if data["total"] > 0 else 0, 2)
            result.append({
                "category": category, "total": data["total"],
                "false_positives": data["false_positives"], "fp_rate": fp_rate,
            })

        return sorted(result, key=lambda x: x["fp_rate"], reverse=True)

    def get_fp_by_source_tool(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        tool_data = defaultdict(lambda: {"total": 0, "false_positives": 0})

        for incident in incidents:
            tool = getattr(incident, "source_tool", None) or "Unknown"
            tool_data[tool]["total"] += 1
            if getattr(incident, "false_positive", False):
                tool_data[tool]["false_positives"] += 1

        result = []
        for tool, data in tool_data.items():
            fp_rate = round((data["false_positives"] / data["total"] * 100) if data["total"] > 0 else 0, 2)
            result.append({"source_tool": tool, "total": data["total"], "false_positives": data["false_positives"], "fp_rate": fp_rate})

        return sorted(result, key=lambda x: x["fp_rate"], reverse=True)

    def get_fp_by_rule(self, incidents: List[Any], min_occurrences: int = 3) -> List[Dict[str, Any]]:
        rule_data = defaultdict(lambda: {"total": 0, "false_positives": 0})

        for incident in incidents:
            rule_name = getattr(incident, "rule_name", None)
            if not rule_name:
                continue
            rule_data[rule_name]["total"] += 1
            if getattr(incident, "false_positive", False):
                rule_data[rule_name]["false_positives"] += 1

        result = []
        for rule, data in rule_data.items():
            if data["total"] < min_occurrences:
                continue
            fp_rate = round((data["false_positives"] / data["total"] * 100), 2)
            result.append({"rule_name": rule, "total": data["total"], "false_positives": data["false_positives"], "fp_rate": fp_rate})

        return sorted(result, key=lambda x: x["fp_rate"], reverse=True)

    def identify_noisy_rules(self, incidents: List[Any], fp_threshold_pct: float = 50.0, min_occurrences: int = 5) -> List[Dict[str, Any]]:
        by_rule = self.get_fp_by_rule(incidents, min_occurrences=min_occurrences)
        return [r for r in by_rule if r["fp_rate"] >= fp_threshold_pct]

    def calculate_alert_fatigue_index(self, incidents: List[Any]) -> Dict[str, Any]:
        total = len(incidents)
        if total == 0:
            return {"fatigue_index": 0.0, "risk_level": "None"}

        fp_data = self.calculate_fp_tp_rates(incidents)
        fp_rate = fp_data["fp_rate"]

        volume_factor = min(1.0, total / 500)
        fatigue_index = round((fp_rate / 100) * 0.7 + volume_factor * 0.3, 4) * 100

        if fatigue_index >= 60:
            risk_level = "High"
        elif fatigue_index >= 35:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        return {"fatigue_index": round(fatigue_index, 2), "risk_level": risk_level, "fp_rate": fp_rate, "total_volume": total}

    def get_fp_trend(self, current_incidents: List[Any], previous_incidents: List[Any]) -> Dict[str, Any]:
        current = self.calculate_fp_tp_rates(current_incidents)
        previous = self.calculate_fp_tp_rates(previous_incidents)

        change = round(current["fp_rate"] - previous["fp_rate"], 2)

        return {
            "current_fp_rate": current["fp_rate"],
            "previous_fp_rate": previous["fp_rate"],
            "change_pct_points": change,
            "trend": "worsening" if change > 2 else ("improving" if change < -2 else "stable"),
        }

    def generate_tuning_recommendations(self, incidents: List[Any], top_n: int = 5) -> List[str]:
        noisy_rules = self.identify_noisy_rules(incidents)
        recommendations = []

        for rule in noisy_rules[:top_n]:
            recommendations.append(
                f"Review and tune rule '{rule['rule_name']}' — generating {rule['fp_rate']}% false positives "
                f"across {rule['total']} alerts"
            )

        if not recommendations:
            recommendations.append("No significantly noisy detection rules identified in this period")

        return recommendations