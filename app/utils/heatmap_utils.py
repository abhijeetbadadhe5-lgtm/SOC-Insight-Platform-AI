from typing import List, Dict, Any, Optional, Tuple
from collections import defaultdict
from app.config import MITRE_TACTICS

DAYS_OF_WEEK = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
HOURS_OF_DAY = list(range(24))

CELL_COLOR_THRESHOLDS = [
    (0, "#F9FAFB"),
    (1, "#DBEAFE"),
    (3, "#93C5FD"),
    (6, "#3B82F6"),
    (10, "#1D4ED8"),
    (20, "#1E3A8A"),
    (float("inf"), "#172554"),
]


def get_cell_color(count: int) -> str:
    for threshold, color in CELL_COLOR_THRESHOLDS:
        if count <= threshold:
            return color
    return CELL_COLOR_THRESHOLDS[-1][1]


def temporal_heatmap(incidents: List[Any], date_field: str = "detected_at") -> Dict[str, Any]:
    matrix = defaultdict(lambda: defaultdict(int))

    for inc in incidents:
        dt = getattr(inc, date_field, None)
        if not dt:
            continue
        day_index = dt.weekday()
        hour = dt.hour
        matrix[day_index][hour] += 1

    cells = []
    max_val = 0

    for day_idx, day_name in enumerate(DAYS_OF_WEEK):
        for hour in HOURS_OF_DAY:
            count = matrix[day_idx][hour]
            max_val = max(max_val, count)
            cells.append({
                "day": day_name,
                "day_index": day_idx,
                "hour": hour,
                "hour_label": f"{hour:02d}:00",
                "count": count,
                "color": get_cell_color(count),
            })

    return {
        "cells": cells,
        "days": DAYS_OF_WEEK,
        "hours": [f"{h:02d}:00" for h in HOURS_OF_DAY],
        "max_value": max_val,
    }


def mitre_heatmap(incidents: List[Any]) -> Dict[str, Any]:
    tactic_technique_counts = defaultdict(lambda: defaultdict(int))
    tactic_counts = defaultdict(int)

    for inc in incidents:
        tactic = inc.mitre_tactic or "Unknown"
        technique = inc.mitre_technique or "Unknown"
        technique_id = inc.mitre_technique_id or ""
        tactic_technique_counts[tactic][f"{technique_id} {technique}".strip()] += 1
        tactic_counts[tactic] += 1

    heatmap_data = []
    for tactic in MITRE_TACTICS:
        techniques = tactic_technique_counts.get(tactic, {})
        total = tactic_counts.get(tactic, 0)
        heatmap_data.append({
            "tactic": tactic,
            "total": total,
            "color": get_cell_color(total),
            "techniques": [
                {
                    "name": tech,
                    "count": count,
                    "color": get_cell_color(count),
                }
                for tech, count in sorted(techniques.items(), key=lambda x: -x[1])
            ],
        })

    unknown_techniques = tactic_technique_counts.get("Unknown", {})
    if unknown_techniques:
        heatmap_data.append({
            "tactic": "Unknown",
            "total": tactic_counts.get("Unknown", 0),
            "color": get_cell_color(tactic_counts.get("Unknown", 0)),
            "techniques": [
                {"name": t, "count": c, "color": get_cell_color(c)}
                for t, c in sorted(unknown_techniques.items(), key=lambda x: -x[1])
            ],
        })

    return {
        "tactics": heatmap_data,
        "total_incidents": sum(tactic_counts.values()),
        "covered_tactics": [t for t in MITRE_TACTICS if tactic_counts.get(t, 0) > 0],
    }


def severity_heatmap_by_source(incidents: List[Any]) -> Dict[str, Any]:
    from app.config import SEVERITY_LEVELS
    matrix = defaultdict(lambda: defaultdict(int))
    sources = set()

    for inc in incidents:
        source = inc.source_tool or "Unknown"
        sev = (inc.severity or "unknown").lower()
        matrix[source][sev] += 1
        sources.add(source)

    source_list = sorted(sources)
    cells = []

    for source in source_list:
        for sev in SEVERITY_LEVELS:
            count = matrix[source][sev]
            cells.append({
                "source": source,
                "severity": sev,
                "count": count,
                "color": get_cell_color(count),
            })

    return {
        "sources": source_list,
        "severities": SEVERITY_LEVELS,
        "cells": cells,
    }


def analyst_workload_heatmap(incidents: List[Any]) -> Dict[str, Any]:
    from app.config import SEVERITY_LEVELS
    matrix = defaultdict(lambda: defaultdict(int))
    analysts = set()

    for inc in incidents:
        analyst = inc.assigned_analyst or "Unassigned"
        sev = (inc.severity or "unknown").lower()
        matrix[analyst][sev] += 1
        analysts.add(analyst)

    analyst_list = sorted(analysts)
    cells = []

    for analyst in analyst_list:
        total = sum(matrix[analyst].values())
        for sev in SEVERITY_LEVELS:
            count = matrix[analyst][sev]
            cells.append({
                "analyst": analyst,
                "severity": sev,
                "count": count,
                "color": get_cell_color(count),
                "weight": count * ({"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}.get(sev, 0)),
            })

    return {
        "analysts": analyst_list,
        "severities": SEVERITY_LEVELS,
        "cells": cells,
    }


def monthly_severity_heatmap(incidents: List[Any]) -> Dict[str, Any]:
    from app.config import SEVERITY_LEVELS
    matrix = defaultdict(lambda: defaultdict(int))
    months = set()

    for inc in incidents:
        dt = inc.detected_at or inc.created_at
        if not dt:
            continue
        month_key = dt.strftime("%Y-%m")
        sev = (inc.severity or "unknown").lower()
        matrix[month_key][sev] += 1
        months.add(month_key)

    month_list = sorted(months)
    cells = []
    max_val = 0

    for month in month_list:
        for sev in SEVERITY_LEVELS:
            count = matrix[month][sev]
            max_val = max(max_val, count)
            cells.append({
                "month": month,
                "severity": sev,
                "count": count,
                "color": get_cell_color(count),
            })

    return {
        "months": month_list,
        "severities": SEVERITY_LEVELS,
        "cells": cells,
        "max_value": max_val,
    }


def alert_heatmap_by_type(alerts: List[Any]) -> Dict[str, Any]:
    matrix = defaultdict(lambda: defaultdict(int))
    tools = set()
    alert_types = set()

    for alert in alerts:
        tool = alert.source_tool or "Unknown"
        atype = alert.alert_type or "Unknown"
        matrix[tool][atype] += 1
        tools.add(tool)
        alert_types.add(atype)

    tool_list = sorted(tools)
    type_list = sorted(alert_types)
    cells = []
    max_val = 0

    for tool in tool_list:
        for atype in type_list:
            count = matrix[tool][atype]
            max_val = max(max_val, count)
            cells.append({
                "tool": tool,
                "alert_type": atype,
                "count": count,
                "color": get_cell_color(count),
            })

    return {
        "tools": tool_list,
        "alert_types": type_list,
        "cells": cells,
        "max_value": max_val,
    }


def generate_color_scale(min_val: int = 0, max_val: int = 100, steps: int = 5) -> List[Dict[str, Any]]:
    scale = []
    step_size = (max_val - min_val) / steps
    for i in range(steps + 1):
        val = int(min_val + i * step_size)
        scale.append({"value": val, "color": get_cell_color(val)})
    return scale