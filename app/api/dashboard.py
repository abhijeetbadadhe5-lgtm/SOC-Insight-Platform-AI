from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func, case, and_, extract
from typing import Optional, List
from datetime import datetime, timedelta
import logging

from app.database.session import get_db
from app.config import settings
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.incident import Incident

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.dashboard")


def parse_date_range(date_from: Optional[str], date_to: Optional[str], period: Optional[str] = None):
    now = datetime.utcnow()
    
    if period:
        days = {"last_7_days": 7, "last_30_days": 30, "last_90_days": 90, "last_365_days": 365}.get(period, 90)
        return now - timedelta(days=days), now
    
    if date_from or date_to:
        start = datetime.fromisoformat(date_from) if date_from else now - timedelta(days=90)
        end = datetime.fromisoformat(date_to) if date_to else now
        return start, end
    
    # No filter - return very wide range to show all data
    return datetime(2000, 1, 1), now


def calculate_mttd_mttr(db: Session, start: datetime, end: datetime) -> tuple[float, float]:
    rows = (
        db.query(Incident.detected_at, Incident.responded_at, Incident.resolved_at)
        .filter(
            Incident.detected_at.between(start, end),
            Incident.false_positive == False,
        )
        .all()
    )

    mttd_values = [
        (r.responded_at - r.detected_at).total_seconds() / 3600
        for r in rows if r.responded_at and r.responded_at > r.detected_at
    ]
    mttr_values = [
        (r.resolved_at - r.detected_at).total_seconds() / 3600
        for r in rows if r.resolved_at and r.resolved_at > r.detected_at
    ]

    mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0.0
    mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0.0
    return mttd, mttr


def calculate_security_posture_score(metrics: dict) -> int:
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
    else:
        score += 0

    mttr = metrics.get("mttr_hours", 999)
    if mttr <= 2.0:
        score += 20
    elif mttr <= 4.0:
        score += 16
    elif mttr <= 8.0:
        score += 10
    elif mttr <= 24.0:
        score += 5
    else:
        score += 0

    fp_rate = metrics.get("false_positive_rate", 100)
    if fp_rate <= 5:
        score += 20
    elif fp_rate <= 10:
        score += 16
    elif fp_rate <= 15:
        score += 12
    elif fp_rate <= 25:
        score += 6
    else:
        score += 0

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


def get_maturity_level(score: int) -> str:
    for level, (low, high) in settings.SOC_MATURITY_THRESHOLDS.items():
        if low <= score <= high:
            return level.title()
    return "Unknown"


@router.get("/summary")
def get_dashboard_summary(
    period: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to, period)

    counts = (
        db.query(
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((Incident.severity == "high", 1), else_=0)).label("high"),
            func.sum(case((Incident.severity == "medium", 1), else_=0)).label("medium"),
            func.sum(case((Incident.severity == "low", 1), else_=0)).label("low"),
            func.sum(case((Incident.severity == "info", 1), else_=0)).label("info"),
            func.sum(case((Incident.false_positive == True, 1), else_=0)).label("false_positives"),
            func.sum(case((Incident.status.in_(["resolved", "closed"]), 1), else_=0)).label("resolved"),
            func.sum(case((Incident.status == "open", 1), else_=0)).label("open_count"),
            func.sum(case((Incident.status == "in_progress", 1), else_=0)).label("in_progress"),
        )
        .filter(Incident.detected_at.between(start, end))
        .one()
    )

    total = counts.total or 0
    critical = counts.critical or 0
    high = counts.high or 0
    medium = counts.medium or 0
    low = counts.low or 0
    info = counts.info or 0
    false_positives = counts.false_positives or 0
    true_positives = total - false_positives
    resolved = counts.resolved or 0
    open_count = counts.open_count or 0
    in_progress = counts.in_progress or 0

    fp_rate = round((false_positives / total * 100) if total > 0 else 0, 2)
    tp_rate = round((true_positives / total * 100) if total > 0 else 0, 2)
    closure_rate = round((resolved / total * 100) if total > 0 else 0, 2)
    detection_rate = round(tp_rate, 2)

    mttd, mttr = calculate_mttd_mttr(db, start, end)

    metrics = {
        "detection_rate": detection_rate,
        "mttd_hours": mttd,
        "mttr_hours": mttr,
        "false_positive_rate": fp_rate,
        "closure_rate": closure_rate,
    }

    posture_score = calculate_security_posture_score(metrics)
    maturity_level = get_maturity_level(posture_score)

    previous_start = start - (end - start)
    previous_total = db.query(Incident).filter(
        Incident.detected_at.between(previous_start, start)
    ).count()
    total_change_pct = round(((total - previous_total) / previous_total * 100) if previous_total > 0 else 0, 1)

    return {
        "date_range": {
            "from": start.isoformat(),
            "to": end.isoformat(),
            "days": (end - start).days,
        },
        "incident_counts": {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "info": info,
            "false_positives": false_positives,
            "true_positives": true_positives,
            "open": open_count,
            "in_progress": in_progress,
            "resolved": resolved,
        },
        "kpi_metrics": {
            "mttd_hours": mttd,
            "mttd_target_hours": settings.MTTD_TARGET_HOURS,
            "mttd_status": "on_target" if mttd <= settings.MTTD_TARGET_HOURS else "needs_improvement",
            "mttr_hours": mttr,
            "mttr_target_hours": settings.MTTR_TARGET_HOURS,
            "mttr_status": "on_target" if mttr <= settings.MTTR_TARGET_HOURS else "needs_improvement",
            "false_positive_rate": fp_rate,
            "fp_target_pct": settings.FALSE_POSITIVE_TARGET_PCT,
            "fp_status": "on_target" if fp_rate <= settings.FALSE_POSITIVE_TARGET_PCT else "needs_improvement",
            "true_positive_rate": tp_rate,
            "closure_rate": closure_rate,
            "closure_target_pct": settings.CLOSURE_RATE_TARGET_PCT,
            "closure_status": "on_target" if closure_rate >= settings.CLOSURE_RATE_TARGET_PCT else "needs_improvement",
            "detection_rate": detection_rate,
            "detection_target_pct": settings.DETECTION_RATE_TARGET_PCT,
        },
        "scores": {
            "security_posture_score": posture_score,
            "soc_maturity_level": maturity_level,
            "soc_maturity_score": posture_score,
            "incident_response_effectiveness": min(100, int((closure_rate * 0.5) + (max(0, 100 - mttr * 5) * 0.3) + (tp_rate * 0.2))),
        },
        "trends": {
            "total_incidents_change_pct": total_change_pct,
            "trend_direction": "up" if total_change_pct > 0 else ("down" if total_change_pct < 0 else "stable"),
        },
    }


@router.get("/severity-distribution")
def get_severity_distribution(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    results = (
        db.query(Incident.severity, func.count(Incident.id).label("count"))
        .filter(Incident.detected_at.between(start, end))
        .group_by(Incident.severity)
        .all()
    )

    total = sum(r.count for r in results)
    distribution = {}
    for r in results:
        distribution[r.severity] = {
            "count": r.count,
            "percentage": round((r.count / total * 100) if total > 0 else 0, 1),
        }

    for level in ["critical", "high", "medium", "low", "info"]:
        if level not in distribution:
            distribution[level] = {"count": 0, "percentage": 0.0}

    return {
        "total": total,
        "distribution": distribution,
        "chart_data": {
            "labels": ["Critical", "High", "Medium", "Low", "Info"],
            "values": [
                distribution.get("critical", {}).get("count", 0),
                distribution.get("high", {}).get("count", 0),
                distribution.get("medium", {}).get("count", 0),
                distribution.get("low", {}).get("count", 0),
                distribution.get("info", {}).get("count", 0),
            ],
            "colors": ["#FF0040", "#FF6B35", "#FFD700", "#00BFFF", "#9B59B6"],
        },
    }


@router.get("/monthly-trends")
def get_monthly_trends(
    months: int = Query(6, ge=1, le=24),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    end = datetime.utcnow()
    start = end - timedelta(days=months * 30)

    results = (
        db.query(
            extract("year", Incident.detected_at).label("year"),
            extract("month", Incident.detected_at).label("month"),
            Incident.severity,
            func.count(Incident.id).label("count"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by("year", "month", Incident.severity)
        .order_by("year", "month")
        .all()
    )

    monthly_data = {}
    for r in results:
        key = f"{int(r.year)}-{int(r.month):02d}"
        if key not in monthly_data:
            monthly_data[key] = {
                "month": key,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
            }
        monthly_data[key][r.severity] = r.count
        monthly_data[key]["total"] += r.count

    sorted_months = sorted(monthly_data.values(), key=lambda x: x["month"])

    return {
        "months": months,
        "data": sorted_months,
        "chart_data": {
            "labels": [d["month"] for d in sorted_months],
            "datasets": {
                "critical": [d["critical"] for d in sorted_months],
                "high": [d["high"] for d in sorted_months],
                "medium": [d["medium"] for d in sorted_months],
                "low": [d["low"] for d in sorted_months],
                "total": [d["total"] for d in sorted_months],
            },
        },
    }


@router.get("/attack-categories")
def get_attack_categories(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    top_n: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    results = (
        db.query(
            Incident.attack_category,
            func.count(Incident.id).label("count"),
            func.sum(case((Incident.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((Incident.severity == "high", 1), else_=0)).label("high"),
            func.sum(case((Incident.severity == "medium", 1), else_=0)).label("medium"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by(Incident.attack_category)
        .order_by(func.count(Incident.id).desc())
        .limit(top_n)
        .all()
    )

    total = db.query(Incident).filter(Incident.detected_at.between(start, end)).count()

    categories = [
        {
            "category": r.attack_category or "Unknown",
            "count": r.count,
            "percentage": round((r.count / total * 100) if total > 0 else 0, 1),
            "critical": int(r.critical or 0),
            "high": int(r.high or 0),
            "medium": int(r.medium or 0),
        }
        for r in results
    ]

    return {
        "total_incidents": total,
        "top_n": top_n,
        "categories": categories,
        "chart_data": {
            "labels": [c["category"] for c in categories],
            "values": [c["count"] for c in categories],
        },
    }


@router.get("/analyst-workload")
def get_analyst_workload(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    results = (
        db.query(
            Incident.assigned_analyst,
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.status.in_(["resolved", "closed"]), 1), else_=0)).label("resolved"),
            func.sum(case((Incident.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((Incident.severity == "high", 1), else_=0)).label("high"),
            func.sum(case((Incident.false_positive == True, 1), else_=0)).label("false_positives"),
        )
        .filter(
            Incident.detected_at.between(start, end),
            Incident.assigned_analyst.isnot(None),
        )
        .group_by(Incident.assigned_analyst)
        .order_by(func.count(Incident.id).desc())
        .all()
    )

    analysts = []
    for r in results:
        total = r.total or 0
        resolved = int(r.resolved or 0)
        fp = int(r.false_positives or 0)
        resolution_rate = round((resolved / total * 100) if total > 0 else 0, 1)
        fp_rate = round((fp / total * 100) if total > 0 else 0, 1)

        analysts.append({
            "analyst": r.assigned_analyst,
            "total_assigned": total,
            "resolved": resolved,
            "critical": int(r.critical or 0),
            "high": int(r.high or 0),
            "false_positives": fp,
            "resolution_rate": resolution_rate,
            "fp_rate": fp_rate,
            "efficiency_score": min(100, int(resolution_rate * 0.7 + max(0, 100 - fp_rate * 2) * 0.3)),
        })

    return {
        "total_analysts": len(analysts),
        "analysts": analysts,
        "chart_data": {
            "labels": [a["analyst"] for a in analysts],
            "total": [a["total_assigned"] for a in analysts],
            "resolved": [a["resolved"] for a in analysts],
            "efficiency": [a["efficiency_score"] for a in analysts],
        },
    }


@router.get("/heatmap")
def get_incident_heatmap(
    months: int = Query(3, ge=1, le=12),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    end = datetime.utcnow()
    start = end - timedelta(days=months * 30)

    results = (
        db.query(
            extract("dow", Incident.detected_at).label("day_of_week"),
            extract("hour", Incident.detected_at).label("hour"),
            func.count(Incident.id).label("count"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by("day_of_week", "hour")
        .all()
    )

    day_names = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
    heatmap_matrix = [[0] * 24 for _ in range(7)]

    for r in results:
        day = int(r.day_of_week)
        hour = int(r.hour)
        heatmap_matrix[day][hour] = r.count

    return {
        "months": months,
        "days": day_names,
        "hours": list(range(24)),
        "matrix": heatmap_matrix,
        "peak_day": day_names[max(range(7), key=lambda d: sum(heatmap_matrix[d]))],
        "peak_hour": max(range(24), key=lambda h: sum(heatmap_matrix[d][h] for d in range(7))),
        "total_incidents": sum(sum(row) for row in heatmap_matrix),
    }


@router.get("/mitre-coverage")
def get_mitre_coverage(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    results = (
        db.query(
            Incident.mitre_tactic,
            Incident.mitre_technique,
            Incident.mitre_technique_id,
            func.count(Incident.id).label("count"),
        )
        .filter(
            Incident.detected_at.between(start, end),
            Incident.mitre_tactic.isnot(None),
        )
        .group_by(Incident.mitre_tactic, Incident.mitre_technique, Incident.mitre_technique_id)
        .order_by(func.count(Incident.id).desc())
        .all()
    )

    tactic_summary = {}
    techniques = []

    for r in results:
        tactic = r.mitre_tactic or "Unknown"
        if tactic not in tactic_summary:
            tactic_summary[tactic] = {"tactic": tactic, "incident_count": 0, "techniques": []}
        tactic_summary[tactic]["incident_count"] += r.count
        tactic_summary[tactic]["techniques"].append(r.mitre_technique)

        techniques.append({
            "tactic": tactic,
            "technique": r.mitre_technique,
            "technique_id": r.mitre_technique_id,
            "count": r.count,
        })

    return {
        "total_techniques_detected": len(results),
        "tactics_covered": list(tactic_summary.keys()),
        "tactic_summary": list(tactic_summary.values()),
        "top_techniques": techniques[:20],
    }


@router.get("/recent-incidents")
def get_recent_incidents(
    limit: int = Query(10, ge=1, le=50),
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    query = db.query(Incident)
    if severity:
        query = query.filter(Incident.severity == severity)

    incidents = (
        query.order_by(Incident.detected_at.desc())
        .limit(limit)
        .all()
    )

    return {
        "total": len(incidents),
        "incidents": [
            {
                "id": i.id,
                "incident_id": i.incident_id,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "attack_category": i.attack_category,
                "affected_host": i.affected_host,
                "assigned_analyst": i.assigned_analyst,
                "mitre_tactic": i.mitre_tactic,
                "detected_at": i.detected_at.isoformat() if i.detected_at else None,
                "false_positive": i.false_positive,
            }
            for i in incidents
        ],
    }


@router.get("/performance-scores")
def get_performance_scores(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    total = db.query(Incident).filter(Incident.detected_at.between(start, end)).count()
    if total == 0:
        return {
            "security_posture_score": 0,
            "soc_maturity_score": 0,
            "ir_effectiveness_score": 0,
            "detection_efficiency_score": 0,
            "response_efficiency_score": 0,
            "maturity_level": "Initial",
            "grade": "N/A",
            "message": "No incident data available for the selected date range.",
        }

    false_positives = db.query(Incident).filter(
        Incident.detected_at.between(start, end),
        Incident.false_positive == True,
    ).count()

    resolved = db.query(Incident).filter(
        Incident.detected_at.between(start, end),
        Incident.status.in_(["resolved", "closed"]),
    ).count()

    fp_rate = (false_positives / total * 100) if total > 0 else 0
    tp_rate = 100 - fp_rate
    closure_rate = (resolved / total * 100) if total > 0 else 0
    mttd = calculate_mttd(db, start, end)
    mttr = calculate_mttr(db, start, end)

    metrics = {
        "detection_rate": tp_rate,
        "mttd_hours": mttd,
        "mttr_hours": mttr,
        "false_positive_rate": fp_rate,
        "closure_rate": closure_rate,
    }

    posture_score = calculate_security_posture_score(metrics)
    maturity_level = get_maturity_level(posture_score)

    detection_efficiency = min(100, int(tp_rate * 0.6 + max(0, 100 - mttd * 10) * 0.4))
    response_efficiency = min(100, int(closure_rate * 0.6 + max(0, 100 - mttr * 4) * 0.4))
    ir_effectiveness = min(100, int((closure_rate * 0.5) + (max(0, 100 - mttr * 5) * 0.3) + (tp_rate * 0.2)))

    if posture_score >= 85:
        grade = "A"
    elif posture_score >= 70:
        grade = "B"
    elif posture_score >= 55:
        grade = "C"
    elif posture_score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "security_posture_score": posture_score,
        "soc_maturity_score": posture_score,
        "ir_effectiveness_score": ir_effectiveness,
        "detection_efficiency_score": detection_efficiency,
        "response_efficiency_score": response_efficiency,
        "maturity_level": maturity_level,
        "grade": grade,
        "score_breakdown": {
            "detection_rate": round(tp_rate, 1),
            "mttd_hours": mttd,
            "mttr_hours": mttr,
            "false_positive_rate": round(fp_rate, 1),
            "closure_rate": round(closure_rate, 1),
        },
        "targets": {
            "mttd_target": settings.MTTD_TARGET_HOURS,
            "mttr_target": settings.MTTR_TARGET_HOURS,
            "fp_target": settings.FALSE_POSITIVE_TARGET_PCT,
            "closure_target": settings.CLOSURE_RATE_TARGET_PCT,
            "detection_target": settings.DETECTION_RATE_TARGET_PCT,
        },
        "target_gaps": {
            "mttd_gap": round(mttd - settings.MTTD_TARGET_HOURS, 2),
            "mttr_gap": round(mttr - settings.MTTR_TARGET_HOURS, 2),
            "fp_gap": round(fp_rate - settings.FALSE_POSITIVE_TARGET_PCT, 2),
            "closure_gap": round(settings.CLOSURE_RATE_TARGET_PCT - closure_rate, 2),
        },
    }


@router.get("/source-tools")
def get_source_tools(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_dashboard")),
):
    start, end = parse_date_range(date_from, date_to)

    results = (
        db.query(
            Incident.source_tool,
            func.count(Incident.id).label("count"),
            func.sum(case((Incident.severity.in_(["critical", "high"]), 1), else_=0)).label("high_severity"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by(Incident.source_tool)
        .order_by(func.count(Incident.id).desc())
        .all()
    )

    total = sum(r.count for r in results)

    return {
        "total": total,
        "sources": [
            {
                "source": r.source_tool or "Unknown",
                "count": r.count,
                "percentage": round((r.count / total * 100) if total > 0 else 0, 1),
                "high_severity_count": int(r.high_severity or 0),
            }
            for r in results
        ],
    }