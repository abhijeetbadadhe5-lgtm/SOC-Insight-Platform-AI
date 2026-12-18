from typing import List, Any, Dict, Optional
from datetime import datetime, timedelta
from collections import defaultdict
import logging

logger = logging.getLogger("soc_insight_ai.analytics.trend_analyzer")


class TrendAnalyzer:

    def get_monthly_trend(self, incidents: List[Any], months: int = 6) -> List[Dict[str, Any]]:
        monthly_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})

        for incident in incidents:
            if not incident.detected_at:
                continue
            key = incident.detected_at.strftime("%Y-%m")
            monthly_data[key]["total"] += 1
            severity = incident.severity if incident.severity in monthly_data[key] else "medium"
            monthly_data[key][severity] += 1

        sorted_keys = sorted(monthly_data.keys())
        result = []
        for key in sorted_keys:
            month_label = datetime.strptime(key, "%Y-%m").strftime("%B %Y")
            result.append({"month": key, "month_label": month_label, **monthly_data[key]})

        return result

    def get_weekly_trend(self, incidents: List[Any], weeks: int = 12) -> List[Dict[str, Any]]:
        weekly_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0})

        for incident in incidents:
            if not incident.detected_at:
                continue
            year, week, _ = incident.detected_at.isocalendar()
            key = f"{year}-W{week:02d}"
            weekly_data[key]["total"] += 1
            if incident.severity == "critical":
                weekly_data[key]["critical"] += 1
            elif incident.severity == "high":
                weekly_data[key]["high"] += 1

        sorted_keys = sorted(weekly_data.keys())
        return [{"week": key, **weekly_data[key]} for key in sorted_keys]

    def get_daily_trend(self, incidents: List[Any], days: int = 30) -> List[Dict[str, Any]]:
        daily_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0})

        for incident in incidents:
            if not incident.detected_at:
                continue
            key = incident.detected_at.strftime("%Y-%m-%d")
            daily_data[key]["total"] += 1
            if incident.severity == "critical":
                daily_data[key]["critical"] += 1
            elif incident.severity == "high":
                daily_data[key]["high"] += 1

        sorted_keys = sorted(daily_data.keys())
        return [{"date": key, **daily_data[key]} for key in sorted_keys]

    def calculate_linear_trend(self, values: List[float]) -> Dict[str, Any]:
        n = len(values)
        if n < 2:
            return {"slope": 0.0, "intercept": values[0] if values else 0.0, "direction": "insufficient_data"}

        x_mean = (n - 1) / 2
        y_mean = sum(values) / n

        numerator = sum((i - x_mean) * (values[i] - y_mean) for i in range(n))
        denominator = sum((i - x_mean) ** 2 for i in range(n))
        slope = numerator / denominator if denominator != 0 else 0.0
        intercept = y_mean - slope * x_mean

        if slope > 0.5:
            direction = "increasing"
        elif slope < -0.5:
            direction = "decreasing"
        else:
            direction = "stable"

        return {"slope": round(slope, 4), "intercept": round(intercept, 4), "direction": direction}

    def forecast_next_periods(self, historical_values: List[float], periods_ahead: int = 3) -> List[float]:
        trend = self.calculate_linear_trend(historical_values)
        n = len(historical_values)

        forecasts = []
        for i in range(1, periods_ahead + 1):
            predicted = trend["intercept"] + trend["slope"] * (n - 1 + i)
            forecasts.append(max(0, round(predicted)))

        return forecasts

    def calculate_forecast_confidence(self, historical_values: List[float]) -> float:
        if len(historical_values) < 3:
            return 0.0

        trend = self.calculate_linear_trend(historical_values)
        n = len(historical_values)
        y_mean = sum(historical_values) / n

        variance = sum(
            (historical_values[i] - (trend["intercept"] + trend["slope"] * i)) ** 2
            for i in range(n)
        ) / n

        std_dev = variance ** 0.5
        confidence = max(0.0, min(1.0, 1 - (std_dev / (y_mean + 1))))
        return round(confidence, 2)

    def build_full_forecast(self, incidents: List[Any], historical_months: int = 6, forecast_months: int = 3) -> Dict[str, Any]:
        monthly_trend = self.get_monthly_trend(incidents, months=historical_months)
        values = [m["total"] for m in monthly_trend]

        if len(values) < 2:
            return {
                "historical_data": monthly_trend,
                "forecast_data": [],
                "trend_direction": "insufficient_data",
                "confidence_level": 0.0,
            }

        trend = self.calculate_linear_trend(values)
        forecasts = self.forecast_next_periods(values, forecast_months)
        confidence = self.calculate_forecast_confidence(values)

        last_month_key = monthly_trend[-1]["month"]
        last_date = datetime.strptime(last_month_key, "%Y-%m")

        forecast_data = []
        for i, predicted_value in enumerate(forecasts, start=1):
            forecast_month = last_date.month + i
            forecast_year = last_date.year
            while forecast_month > 12:
                forecast_month -= 12
                forecast_year += 1
            forecast_data.append({
                "month": f"{forecast_year}-{forecast_month:02d}",
                "predicted_total": predicted_value,
            })

        return {
            "historical_data": monthly_trend,
            "forecast_data": forecast_data,
            "trend_direction": trend["direction"],
            "confidence_level": confidence,
        }

    def get_attack_category_trend(self, incidents: List[Any], months: int = 6) -> Dict[str, List[Dict]]:
        category_monthly = defaultdict(lambda: defaultdict(int))

        for incident in incidents:
            if not incident.detected_at:
                continue
            month_key = incident.detected_at.strftime("%Y-%m")
            category = incident.attack_category or "Other"
            category_monthly[category][month_key] += 1

        result = {}
        for category, monthly_counts in category_monthly.items():
            sorted_months = sorted(monthly_counts.keys())
            result[category] = [{"month": m, "count": monthly_counts[m]} for m in sorted_months]

        return result

    def detect_anomaly_spike(self, daily_values: List[int], threshold_multiplier: float = 2.0) -> List[int]:
        if len(daily_values) < 5:
            return []

        mean_value = sum(daily_values) / len(daily_values)
        variance = sum((v - mean_value) ** 2 for v in daily_values) / len(daily_values)
        std_dev = variance ** 0.5

        threshold = mean_value + (threshold_multiplier * std_dev)
        return [i for i, v in enumerate(daily_values) if v > threshold and v > 0]

    def calculate_period_over_period_change(self, current_total: int, previous_total: int) -> Dict[str, Any]:
        if previous_total == 0:
            change_pct = 100.0 if current_total > 0 else 0.0
        else:
            change_pct = round(((current_total - previous_total) / previous_total) * 100, 2)

        return {
            "current": current_total,
            "previous": previous_total,
            "change_pct": change_pct,
            "direction": "up" if change_pct > 0 else ("down" if change_pct < 0 else "stable"),
        }