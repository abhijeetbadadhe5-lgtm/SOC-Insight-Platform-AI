from typing import List, Dict, Any, Optional, Tuple
from collections import Counter, defaultdict
from datetime import datetime
from app.config import settings

SEVERITY_COLORS = {
    "critical": "#DC2626",
    "high": "#EA580C",
    "medium": "#D97706",
    "low": "#16A34A",
    "info": "#2563EB",
    "unknown": "#6B7280",
}

STATUS_COLORS = {
    "open": "#DC2626",
    "in_progress": "#D97706",
    "resolved": "#16A34A",
    "closed": "#6B7280",
    "false_positive": "#9333EA",
}

CHART_COLOR_PALETTE = [
    "#2563EB", "#DC2626", "#16A34A", "#D97706", "#9333EA",
    "#0891B2", "#BE185D", "#15803D", "#B45309", "#7C3AED",
]


def severity_distribution(incidents: List[Any]) -> Dict[str, int]:
    counts = {s: 0 for s in settings.SEVERITY_WEIGHTS}
    for inc in incidents:
        sev = (inc.severity or "unknown").lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def status_distribution(incidents: List[Any]) -> Dict[str, int]:
    counts = Counter()
    for inc in incidents:
        status = (inc.status or "unknown").lower()
        counts[status] += 1
    return dict(counts)


def severity_pie_chart_data(incidents: List[Any]) -> Dict[str, Any]:
    dist = severity_distribution(incidents)
    labels = [k for k, v in dist.items() if v > 0]
    values = [dist[k] for k in labels]
    colors = [SEVERITY_COLORS.get(k, SEVERITY_COLORS["unknown"]) for k in labels]
    return {"labels": labels, "values": values, "colors": colors}


def incidents_over_time(
    incidents: List[Any],
    date_field: str = "detected_at",
    group_by: str = "month",
) -> Dict[str, Any]:
    buckets = defaultdict(int)

    for inc in incidents:
        dt = getattr(inc, date_field, None)
        if not dt:
            continue
        if group_by == "day":
            key = dt.strftime("%Y-%m-%d")
        elif group_by == "week":
            key = dt.strftime("%Y-W%W")
        elif group_by == "month":
            key = dt.strftime("%Y-%m")
        elif group_by == "quarter":
            q = (dt.month - 1) // 3 + 1
            key = f"{dt.year}-Q{q}"
        else:
            key = dt.strftime("%Y-%m")
        buckets[key] += 1

    sorted_keys = sorted(buckets.keys())
    return {
        "labels": sorted_keys,
        "values": [buckets[k] for k in sorted_keys],
    }


def severity_trend_over_time(
    incidents: List[Any],
    date_field: str = "detected_at",
    group_by: str = "month",
) -> Dict[str, Any]:
    buckets = defaultdict(lambda: defaultdict(int))

    for inc in incidents:
        dt = getattr(inc, date_field, None)
        if not dt:
            continue
        sev = (inc.severity or "unknown").lower()
        if group_by == "month":
            key = dt.strftime("%Y-%m")
        elif group_by == "week":
            key = dt.strftime("%Y-W%W")
        else:
            key = dt.strftime("%Y-%m-%d")
        buckets[key][sev] += 1

    sorted_keys = sorted(buckets.keys())
    severities = list(settings.SEVERITY_WEIGHTS.keys())

    datasets = []
    for sev in severities:
        datasets.append({
            "label": sev.capitalize(),
            "data": [buckets[k].get(sev, 0) for k in sorted_keys],
            "color": SEVERITY_COLORS.get(sev, SEVERITY_COLORS["unknown"]),
        })

    return {"labels": sorted_keys, "datasets": datasets}


def attack_category_bar_data(incidents: List[Any], top_n: int = 10) -> Dict[str, Any]:
    counts = Counter()
    for inc in incidents:
        cat = inc.attack_category or "Unknown"
        counts[cat] += 1
    top = counts.most_common(top_n)
    labels = [t[0] for t in top]
    values = [t[1] for t in top]
    colors = [CHART_COLOR_PALETTE[i % len(CHART_COLOR_PALETTE)] for i in range(len(labels))]
    return {"labels": labels, "values": values, "colors": colors}


def source_tool_distribution(incidents: List[Any]) -> Dict[str, Any]:
    counts = Counter()
    for inc in incidents:
        tool = inc.source_tool or "Unknown"
        counts[tool] += 1
    labels = list(counts.keys())
    values = list(counts.values())
    colors = [CHART_COLOR_PALETTE[i % len(CHART_COLOR_PALETTE)] for i in range(len(labels))]
    return {"labels": labels, "values": values, "colors": colors}


def analyst_performance_data(incidents: List[Any]) -> Dict[str, Any]:
    analyst_counts = Counter()
    analyst_resolved = Counter()
    analyst_mttr = defaultdict(list)

    for inc in incidents:
        analyst = inc.assigned_analyst or "Unassigned"
        analyst_counts[analyst] += 1
        if inc.status in ("resolved", "closed"):
            analyst_resolved[analyst] += 1
        if inc.mttr_hours is not None:
            analyst_mttr[analyst].append(inc.mttr_hours)

    analysts = list(analyst_counts.keys())
    return {
        "analysts": analysts,
        "total_assigned": [analyst_counts[a] for a in analysts],
        "resolved": [analyst_resolved[a] for a in analysts],
        "avg_mttr_hours": [
            round(sum(analyst_mttr[a]) / len(analyst_mttr[a]), 2) if analyst_mttr[a] else None
            for a in analysts
        ],
    }


def mitre_tactic_distribution(incidents: List[Any]) -> Dict[str, Any]:
    counts = Counter()
    for inc in incidents:
        tactic = inc.mitre_tactic or "Unknown"
        counts[tactic] += 1
    labels = list(counts.keys())
    values = list(counts.values())
    return {"labels": labels, "values": values}


def false_positive_trend(incidents: List[Any], group_by: str = "month") -> Dict[str, Any]:
    total_buckets = defaultdict(int)
    fp_buckets = defaultdict(int)

    for inc in incidents:
        dt = inc.detected_at or inc.created_at
        if not dt:
            continue
        key = dt.strftime("%Y-%m") if group_by == "month" else dt.strftime("%Y-W%W")
        total_buckets[key] += 1
        if inc.false_positive:
            fp_buckets[key] += 1

    sorted_keys = sorted(total_buckets.keys())
    fp_rates = [
        round(fp_buckets[k] / total_buckets[k] * 100, 1) if total_buckets[k] else 0
        for k in sorted_keys
    ]

    return {"labels": sorted_keys, "fp_rates": fp_rates, "fp_target": settings.FALSE_POSITIVE_TARGET_PCT}


def mttd_mttr_comparison(incidents: List[Any]) -> Dict[str, Any]:
    mttd_list = [inc.mttd_hours for inc in incidents if inc.mttd_hours is not None]
    mttr_list = [inc.mttr_hours for inc in incidents if inc.mttr_hours is not None]

    def stats(values):
        if not values:
            return {"avg": None, "min": None, "max": None, "median": None}
        sorted_v = sorted(values)
        n = len(sorted_v)
        median = sorted_v[n // 2] if n % 2 else (sorted_v[n // 2 - 1] + sorted_v[n // 2]) / 2
        return {
            "avg": round(sum(values) / n, 2),
            "min": round(min(values), 2),
            "max": round(max(values), 2),
            "median": round(median, 2),
        }

    return {
        "mttd": stats(mttd_list),
        "mttr": stats(mttr_list),
        "mttd_target": settings.MTTD_TARGET_HOURS,
        "mttr_target": settings.MTTR_TARGET_HOURS,
    }


def risk_score_histogram(incidents: List[Any], bins: int = 10) -> Dict[str, Any]:
    scores = [inc.risk_score for inc in incidents if inc.risk_score is not None]
    if not scores:
        return {"labels": [], "values": []}

    bin_size = 100 / bins
    bucket_counts = defaultdict(int)

    for score in scores:
        bucket = int(score / bin_size) * bin_size
        bucket = min(bucket, 100 - bin_size)
        bucket_counts[bucket] += 1

    labels = [f"{int(b)}-{int(b + bin_size)}" for b in sorted(bucket_counts)]
    values = [bucket_counts[b] for b in sorted(bucket_counts)]
    return {"labels": labels, "values": values}


def geo_distribution(incidents: List[Any]) -> List[Dict[str, Any]]:
    geo_counts = Counter()
    for inc in incidents:
        country = inc.geo_country or "Unknown"
        geo_counts[country] += 1
    return [{"country": k, "count": v} for k, v in geo_counts.most_common()]


def build_metric_card(label: str, value, unit: str = "", delta: Optional[float] = None, target: Optional[float] = None) -> Dict[str, Any]:
    card = {"label": label, "value": value, "unit": unit}
    if delta is not None:
        card["delta"] = round(delta, 2)
        card["delta_positive"] = delta >= 0
    if target is not None:
        card["target"] = target
        if isinstance(value, (int, float)) and value is not None:
            card["on_target"] = value <= target
    return card