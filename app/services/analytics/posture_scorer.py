from typing import List, Any, Dict, Optional
import logging

logger = logging.getLogger("soc_insight_ai.analytics.posture_scorer")


class PostureScorer:

    MATURITY_THRESHOLDS = {
        "Initial": (0, 20), "Developing": (21, 40), "Defined": (41, 60),
        "Managed": (61, 80), "Optimizing": (81, 100),
    }

    DEFAULT_TARGETS = {
        "mttd_hours": 1.0, "mttr_hours": 4.0, "false_positive_rate": 15.0,
        "closure_rate": 95.0, "detection_rate": 90.0,
    }

    def calculate_posture_score(self, metrics: Dict[str, Any]) -> int:
        score = 0

        detection_rate = metrics.get("detection_rate", 0)
        if detection_rate >= 90:
            score += 25
        elif detection_rate >= 75:
            score += 18
        elif detection_rate >= 60:
            score += 12
        else:
            score += max(0, int(detection_rate / 4))

        mttd = metrics.get("mttd_hours", 999)
        if mttd <= 0.5:
            score += 20
        elif mttd <= 1.0:
            score += 16
        elif mttd <= 2.0:
            score += 10
        elif mttd <= 4.0:
            score += 5

        mttr = metrics.get("mttr_hours", 999)
        if mttr <= 2.0:
            score += 20
        elif mttr <= 4.0:
            score += 16
        elif mttr <= 8.0:
            score += 10
        elif mttr <= 24.0:
            score += 5

        fp_rate = metrics.get("false_positive_rate", 100)
        if fp_rate <= 5:
            score += 20
        elif fp_rate <= 10:
            score += 16
        elif fp_rate <= 15:
            score += 12
        elif fp_rate <= 25:
            score += 6

        closure_rate = metrics.get("closure_rate", 0)
        if closure_rate >= 95:
            score += 15
        elif closure_rate >= 85:
            score += 12
        elif closure_rate >= 70:
            score += 8
        else:
            score += max(0, int(closure_rate / 10))

        return min(100, max(0, score))

    def get_maturity_level(self, score: int) -> str:
        for level, (low, high) in self.MATURITY_THRESHOLDS.items():
            if low <= score <= high:
                return level
        return "Unknown"

    def calculate_detection_efficiency_score(self, detection_rate: float, mttd_hours: float) -> int:
        return min(100, int(detection_rate * 0.6 + max(0, 100 - mttd_hours * 10) * 0.4))

    def calculate_response_efficiency_score(self, closure_rate: float, mttr_hours: float) -> int:
        return min(100, int(closure_rate * 0.6 + max(0, 100 - mttr_hours * 4) * 0.4))

    def calculate_ir_effectiveness_score(self, closure_rate: float, mttr_hours: float, detection_rate: float) -> int:
        return min(100, int(
            (closure_rate * 0.5) +
            (max(0, 100 - mttr_hours * 5) * 0.3) +
            (detection_rate * 0.2)
        ))

    def get_grade(self, score: int) -> str:
        if score >= 85:
            return "A"
        elif score >= 70:
            return "B"
        elif score >= 55:
            return "C"
        elif score >= 40:
            return "D"
        return "F"

    def get_target_gaps(self, metrics: Dict[str, Any], targets: Optional[Dict[str, float]] = None) -> Dict[str, float]:
        t = targets or self.DEFAULT_TARGETS

        return {
            "mttd_gap": round(metrics.get("mttd_hours", 0) - t["mttd_hours"], 2),
            "mttr_gap": round(metrics.get("mttr_hours", 0) - t["mttr_hours"], 2),
            "fp_gap": round(metrics.get("false_positive_rate", 0) - t["false_positive_rate"], 2),
            "closure_gap": round(t["closure_rate"] - metrics.get("closure_rate", 0), 2),
            "detection_gap": round(t["detection_rate"] - metrics.get("detection_rate", 0), 2),
        }

    def build_full_score_report(self, metrics: Dict[str, Any], targets: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
        posture_score = self.calculate_posture_score(metrics)
        maturity_level = self.get_maturity_level(posture_score)

        detection_rate = metrics.get("detection_rate", 0)
        mttd = metrics.get("mttd_hours", 0)
        mttr = metrics.get("mttr_hours", 0)
        closure_rate = metrics.get("closure_rate", 0)

        detection_efficiency = self.calculate_detection_efficiency_score(detection_rate, mttd)
        response_efficiency = self.calculate_response_efficiency_score(closure_rate, mttr)
        ir_effectiveness = self.calculate_ir_effectiveness_score(closure_rate, mttr, detection_rate)
        grade = self.get_grade(posture_score)
        gaps = self.get_target_gaps(metrics, targets)

        return {
            "security_posture_score": posture_score,
            "soc_maturity_score": posture_score,
            "soc_maturity_level": maturity_level,
            "detection_efficiency_score": detection_efficiency,
            "response_efficiency_score": response_efficiency,
            "ir_effectiveness_score": ir_effectiveness,
            "grade": grade,
            "target_gaps": gaps,
        }

    def compare_to_previous_score(self, current_score: int, previous_score: int) -> Dict[str, Any]:
        change = current_score - previous_score
        return {
            "current_score": current_score,
            "previous_score": previous_score,
            "change": change,
            "direction": "improved" if change > 0 else ("declined" if change < 0 else "unchanged"),
        }