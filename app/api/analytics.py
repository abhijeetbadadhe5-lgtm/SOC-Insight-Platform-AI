from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func, case, extract
from typing import Optional, List
from datetime import datetime, timedelta
import logging

from app.database.session import get_db
from app.config import settings
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.incident import Incident
from app.models.alert import Alert

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.analytics")


def parse_date_range(date_from: Optional[str], date_to: Optional[str]):
    now = datetime.utcnow()
    start = datetime.fromisoformat(date_from) if date_from else now - timedelta(days=90)
    end = datetime.fromisoformat(date_to) if date_to else now
    return start, end


PERIOD_DAYS = {
    "last_7_days": 7, "last_30_days": 30, "last_90_days": 90,
    "last_180_days": 180, "last_365_days": 365, "all": None,
}


def period_start(period: Optional[str]) -> Optional[datetime]:
    days = PERIOD_DAYS.get(period, 90)
    if days is None:
        return None
    return datetime.utcnow() - timedelta(days=days)


def bucket_key(dt: datetime, group_by: str) -> str:
    if not dt:
        return "unknown"
    if group_by == "day":
        return dt.strftime("%Y-%m-%d")
    if group_by == "week":
        iso = dt.isocalendar()
        return f"{iso[0]}-W{iso[1]:02d}"
    return dt.strftime("%Y-%m")


@router.get("/false-positive-rate")
def get_false_positive_rate(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    group_by: str = Query(default="month"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    counts = (
        db.query(
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.false_positive == True, 1), else_=0)).label("false_positives"),
        )
        .filter(Incident.detected_at.between(start, end))
        .one()
    )
    total = counts.total or 0
    false_positives = counts.false_positives or 0

    fp_rate = round((false_positives / total * 100) if total > 0 else 0, 2)
    tp_rate = round(100 - fp_rate, 2)

    by_category = (
        db.query(
            Incident.attack_category,
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.false_positive == True, 1), else_=0)).label("fp_count"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by(Incident.attack_category)
        .all()
    )

    category_breakdown = [
        {
            "category": r.attack_category or "Unknown",
            "total": r.total,
            "false_positives": int(r.fp_count or 0),
            "fp_rate": round((int(r.fp_count or 0) / r.total * 100) if r.total > 0 else 0, 2),
        }
        for r in by_category
    ]

    return {
        "total_incidents": total,
        "false_positives": false_positives,
        "true_positives": total - false_positives,
        "false_positive_rate": fp_rate,
        "true_positive_rate": tp_rate,
        "target_fp_rate": settings.FALSE_POSITIVE_TARGET_PCT,
        "status": "on_target" if fp_rate <= settings.FALSE_POSITIVE_TARGET_PCT else "needs_improvement",
        "by_category": category_breakdown,
    }


@router.get("/detection-efficiency")
def get_detection_efficiency(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    incidents = (
        db.query(Incident.detected_at, Incident.responded_at, Incident.false_positive)
        .filter(Incident.detected_at.between(start, end))
        .all()
    )
    total = len(incidents)

    if total == 0:
        return {
            "detection_rate": 0,
            "avg_mttd_hours": 0,
            "median_mttd_hours": 0,
            "p95_mttd_hours": 0,
            "detections_within_target": 0,
            "detection_efficiency_score": 0,
        }

    mttd_values = sorted([
        (i.responded_at - i.detected_at).total_seconds() / 3600
        for i in incidents
        if i.responded_at and i.detected_at and i.responded_at > i.detected_at
    ])

    false_positives = sum(1 for i in incidents if i.false_positive)
    detection_rate = round(((total - false_positives) / total * 100), 2)

    avg_mttd = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0
    median_mttd = round(mttd_values[len(mttd_values) // 2], 2) if mttd_values else 0
    p95_index = int(len(mttd_values) * 0.95) if mttd_values else 0
    p95_mttd = round(mttd_values[min(p95_index, len(mttd_values) - 1)], 2) if mttd_values else 0

    within_target = sum(1 for v in mttd_values if v <= settings.MTTD_TARGET_HOURS)
    within_target_pct = round((within_target / len(mttd_values) * 100) if mttd_values else 0, 2)

    efficiency_score = min(100, int(detection_rate * 0.5 + max(0, 100 - avg_mttd * 10) * 0.5))

    return {
        "total_incidents": total,
        "detection_rate": detection_rate,
        "avg_mttd_hours": avg_mttd,
        "median_mttd_hours": median_mttd,
        "p95_mttd_hours": p95_mttd,
        "mttd_target_hours": settings.MTTD_TARGET_HOURS,
        "detections_within_target_pct": within_target_pct,
        "detection_efficiency_score": efficiency_score,
    }


@router.get("/response-efficiency")
def get_response_efficiency(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    incidents = (
        db.query(Incident.detected_at, Incident.resolved_at, Incident.status)
        .filter(
            Incident.detected_at.between(start, end),
            Incident.false_positive == False,
        )
        .all()
    )
    total = len(incidents)

    if total == 0:
        return {
            "closure_rate": 0,
            "avg_mttr_hours": 0,
            "median_mttr_hours": 0,
            "p95_mttr_hours": 0,
            "response_efficiency_score": 0,
        }

    mttr_values = sorted([
        (i.resolved_at - i.detected_at).total_seconds() / 3600
        for i in incidents
        if i.resolved_at and i.detected_at and i.resolved_at > i.detected_at
    ])

    resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])
    closure_rate = round((resolved / total * 100), 2)

    avg_mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0
    median_mttr = round(mttr_values[len(mttr_values) // 2], 2) if mttr_values else 0
    p95_index = int(len(mttr_values) * 0.95) if mttr_values else 0
    p95_mttr = round(mttr_values[min(p95_index, len(mttr_values) - 1)], 2) if mttr_values else 0

    within_target = sum(1 for v in mttr_values if v <= settings.MTTR_TARGET_HOURS)
    within_target_pct = round((within_target / len(mttr_values) * 100) if mttr_values else 0, 2)

    efficiency_score = min(100, int(closure_rate * 0.5 + max(0, 100 - avg_mttr * 4) * 0.5))

    return {
        "total_incidents": total,
        "closure_rate": closure_rate,
        "avg_mttr_hours": avg_mttr,
        "median_mttr_hours": median_mttr,
        "p95_mttr_hours": p95_mttr,
        "mttr_target_hours": settings.MTTR_TARGET_HOURS,
        "resolutions_within_target_pct": within_target_pct,
        "response_efficiency_score": efficiency_score,
    }


@router.get("/incident-closure-rate")
def get_closure_rate(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    counts = (
        db.query(
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.status == "closed", 1), else_=0)).label("closed"),
            func.sum(case((Incident.status == "resolved", 1), else_=0)).label("resolved"),
            func.sum(case((Incident.status == "open", 1), else_=0)).label("open_count"),
            func.sum(case((Incident.status == "in_progress", 1), else_=0)).label("in_progress"),
        )
        .filter(Incident.detected_at.between(start, end))
        .one()
    )
    total = counts.total or 0
    closed = counts.closed or 0
    resolved = counts.resolved or 0
    open_count = counts.open_count or 0
    in_progress = counts.in_progress or 0

    closure_rate = round(((closed + resolved) / total * 100) if total > 0 else 0, 2)

    return {
        "total_incidents": total,
        "closed": closed,
        "resolved": resolved,
        "open": open_count,
        "in_progress": in_progress,
        "closure_rate": closure_rate,
        "target_closure_rate": settings.CLOSURE_RATE_TARGET_PCT,
        "status": "on_target" if closure_rate >= settings.CLOSURE_RATE_TARGET_PCT else "needs_improvement",
    }


@router.get("/trend-forecast")
def get_trend_forecast(
    metric: str = Query(default="total_incidents"),
    forecast_months: int = Query(default=3, ge=1, le=12),
    historical_months: int = Query(default=6, ge=3, le=24),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    end = datetime.utcnow()
    start = end - timedelta(days=historical_months * 30)

    results = (
        db.query(
            extract("year", Incident.detected_at).label("year"),
            extract("month", Incident.detected_at).label("month"),
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((Incident.severity == "high", 1), else_=0)).label("high"),
        )
        .filter(Incident.detected_at.between(start, end))
        .group_by("year", "month")
        .order_by("year", "month")
        .all()
    )

    historical_data = [
        {
            "period": f"{int(r.year)}-{int(r.month):02d}",
            "total_incidents": r.total,
            "critical_incidents": int(r.critical or 0),
            "high_incidents": int(r.high or 0),
        }
        for r in results
    ]

    if len(historical_data) < 2:
        trend_direction = "insufficient_data"
        forecast_data = []
        confidence = 0.0
    else:
        values = [d["total_incidents"] for d in historical_data]
        n = len(values)
        x_mean = (n - 1) / 2
        y_mean = sum(values) / n
        numerator = sum((i - x_mean) * (values[i] - y_mean) for i in range(n))
        denominator = sum((i - x_mean) ** 2 for i in range(n))
        slope = numerator / denominator if denominator != 0 else 0
        intercept = y_mean - slope * x_mean

        trend_direction = "increasing" if slope > 0.5 else ("decreasing" if slope < -0.5 else "stable")

        forecast_data = []
        last_year, last_month = int(results[-1].year), int(results[-1].month)
        for i in range(1, forecast_months + 1):
            forecast_month = last_month + i
            forecast_year = last_year
            while forecast_month > 12:
                forecast_month -= 12
                forecast_year += 1
            predicted_value = max(0, round(intercept + slope * (n - 1 + i)))
            forecast_data.append({
                "period": f"{forecast_year}-{forecast_month:02d}",
                "predicted_total_incidents": predicted_value,
            })

        variance = sum((values[i] - (intercept + slope * i)) ** 2 for i in range(n)) / n
        confidence = max(0.0, min(1.0, 1 - (variance ** 0.5 / (y_mean + 1))))

    return {
        "metric": metric,
        "historical_data": historical_data,
        "forecast_data": forecast_data,
        "trend_direction": trend_direction,
        "confidence_level": round(confidence, 2),
        "forecast_months": forecast_months,
    }


@router.get("/root-cause-summary")
def get_root_cause_summary(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    incidents = (
        db.query(Incident)
        .filter(
            Incident.detected_at.between(start, end),
            Incident.root_cause.isnot(None),
        )
        .all()
    )

    root_cause_counts = {}
    for i in incidents:
        rc = i.root_cause.strip() if i.root_cause else "Unknown"
        root_cause_counts[rc] = root_cause_counts.get(rc, 0) + 1

    sorted_causes = sorted(root_cause_counts.items(), key=lambda x: x[1], reverse=True)

    return {
        "total_analyzed": len(incidents),
        "root_causes": [{"cause": cause, "count": count} for cause, count in sorted_causes[:20]],
    }


@router.get("/compliance-mapping")
def get_compliance_mapping(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    frameworks: Optional[List[str]] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)
    selected_frameworks = frameworks or settings.COMPLIANCE_FRAMEWORKS

    counts = (
        db.query(
            func.count(Incident.id).label("total"),
            func.sum(case((Incident.compliance_frameworks.isnot(None), 1), else_=0)).label("mapped"),
        )
        .filter(Incident.detected_at.between(start, end))
        .one()
    )
    total = counts.total or 0
    incidents_with_mapping = counts.mapped or 0
    coverage_pct = round((incidents_with_mapping / total * 100) if total > 0 else 0, 2)

    framework_data = []
    for framework in selected_frameworks:
        framework_data.append({
            "framework": framework,
            "incidents_mapped": incidents_with_mapping,
            "coverage_percentage": coverage_pct,
        })

    return {
        "date_range": {"from": start.isoformat(), "to": end.isoformat()},
        "total_incidents": total,
        "frameworks": framework_data,
    }


@router.get("/risk-assessment")
def get_risk_assessment(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_analytics")),
):
    start, end = parse_date_range(date_from, date_to)

    incidents = (
        db.query(
            Incident.severity,
            Incident.data_breach,
            Incident.requires_patching,
            Incident.risk_score,
        )
        .filter(Incident.detected_at.between(start, end))
        .all()
    )
    total = len(incidents)

    if total == 0:
        return {"overall_risk_score": 0, "risk_level": "Unknown", "risk_factors": []}

    critical_count = sum(1 for i in incidents if i.severity == "critical")
    high_count = sum(1 for i in incidents if i.severity == "high")
    data_breach_count = sum(1 for i in incidents if i.data_breach)
    unpatched_count = sum(1 for i in incidents if i.requires_patching)
    avg_risk_score = sum(i.risk_score for i in incidents if i.risk_score) / max(1, sum(1 for i in incidents if i.risk_score))

    risk_score = min(10.0, round(
        (critical_count / total * 4) +
        (high_count / total * 2) +
        (data_breach_count / total * 3) +
        (unpatched_count / total * 1), 2
    ))

    if risk_score >= 7:
        risk_level = "Critical"
    elif risk_score >= 5:
        risk_level = "High"
    elif risk_score >= 3:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "total_incidents": total,
        "overall_risk_score": risk_score,
        "risk_level": risk_level,
        "risk_factors": [
            {"factor": "Critical Severity Incidents", "count": critical_count, "weight": "high"},
            {"factor": "High Severity Incidents", "count": high_count, "weight": "medium"},
            {"factor": "Data Breach Events", "count": data_breach_count, "weight": "critical"},
            {"factor": "Unpatched Vulnerabilities", "count": unpatched_count, "weight": "medium"},
        ],
    }



@router.get("/severity-distribution")
def get_severity_distribution(
    period: Optional[str] = Query(default="last_30_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    days = {"last_7_days": 7, "last_30_days": 30, "last_90_days": 90, "last_365_days": 365}.get(period, 30)
    start = datetime.utcnow() - timedelta(days=days)

    results = (
        db.query(Incident.severity, func.count(Incident.id).label("count"))
        .filter(Incident.detected_at >= start)
        .group_by(Incident.severity)
        .all()
    )

    SCOLORS = {"critical": "#FF0040", "high": "#FF6B35", "medium": "#FFD700", "low": "#22C55E", "info": "#9B59B6"}
    sevs = [(s, c) for s, c in results if s]
    return {
        "labels": [s for s, c in sevs],
        "values": [c for s, c in sevs],
        "colors": [SCOLORS.get(s, "#3B82F6") for s, c in sevs],
    }


@router.get("/incidents-over-time")
def get_incidents_over_time(
    period: Optional[str] = Query(default="last_30_days"),
    group_by: Optional[str] = Query(default="month"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    days = {"last_7_days": 7, "last_30_days": 30, "last_90_days": 90, "last_365_days": 365}.get(period, 30)
    start = datetime.utcnow() - timedelta(days=days)

    results = (
        db.query(
            extract("year", Incident.detected_at).label("year"),
            extract("month", Incident.detected_at).label("month"),
            func.count(Incident.id).label("count"),
        )
        .filter(Incident.detected_at >= start)
        .group_by("year", "month")
        .order_by("year", "month")
        .all()
    )

    return {
        "labels": [f"{int(r.year)}-{int(r.month):02d}" for r in results],
        "values": [r.count for r in results],
    }


@router.get("/attack-categories")
def get_attack_categories(
    period: Optional[str] = Query(default="last_30_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    days = {"last_7_days": 7, "last_30_days": 30, "last_90_days": 90, "last_365_days": 365}.get(period, 30)
    start = datetime.utcnow() - timedelta(days=days)

    results = (
        db.query(Incident.attack_category, func.count(Incident.id).label("count"))
        .filter(Incident.detected_at >= start)
        .group_by(Incident.attack_category)
        .order_by(func.count(Incident.id).desc())
        .limit(10)
        .all()
    )

    return {
        "labels": [r.attack_category or "Unknown" for r in results],
        "values": [r.count for r in results],
        "colors": ["#3B82F6"] * len(results),
    }


@router.get("/temporal-heatmap")
def get_temporal_heatmap(
    period: Optional[str] = Query(default="last_30_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    days = {"last_7_days": 7, "last_30_days": 30, "last_90_days": 90, "last_365_days": 365}.get(period, 30)
    start = datetime.utcnow() - timedelta(days=days)

    results = (
        db.query(
            extract("dow", Incident.detected_at).label("day"),
            extract("hour", Incident.detected_at).label("hour"),
            func.count(Incident.id).label("count"),
        )
        .filter(Incident.detected_at >= start)
        .group_by("day", "hour")
        .all()
    )

    day_names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
    cells = [
        {"day_index": int(r.day), "hour": int(r.hour), "count": r.count}
        for r in results
        if r.day is not None and r.hour is not None
    ]

    return {
        "days": day_names,
        "hours": list(range(24)),
        "cells": cells,
    }


SEVERITY_COLORS = {"critical": "#FF0040", "high": "#FF6B35", "medium": "#FFD700", "low": "#22C55E", "info": "#9B59B6"}


@router.get("/summary")
def get_analytics_summary(
    period: Optional[str] = Query(default="last_90_days"),
    group_by: Optional[str] = Query(default="month"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Was missing entirely - the Analytics page's top KPI row (Total Incidents,
    TP/FP rate, Closure Rate, Escalation Rate, Data Breaches) has been calling
    this since it was written, but nothing on the backend answered it.
    """
    start = period_start(period)
    query = db.query(Incident)
    if start:
        query = query.filter(Incident.detected_at >= start)

    counts = query.with_entities(
        func.count(Incident.id).label("total"),
        func.sum(case((Incident.false_positive == True, 1), else_=0)).label("false_positives"),
        func.sum(case((Incident.status.in_(["resolved", "closed"]), 1), else_=0)).label("closed"),
        func.sum(case((Incident.escalated == True, 1), else_=0)).label("escalated"),
        func.sum(case((Incident.data_breach == True, 1), else_=0)).label("data_breaches"),
    ).one()

    total = counts.total or 0
    fp = counts.false_positives or 0
    fp_rate = round((fp / total * 100) if total else 0, 2)

    return {
        "metrics": {
            "total": total,
            "tp_rate": round(100 - fp_rate, 2),
            "fp_rate": fp_rate,
            "closure_rate": round(((counts.closed or 0) / total * 100) if total else 0, 2),
            "escalation_rate": round(((counts.escalated or 0) / total * 100) if total else 0, 2),
            "data_breaches": counts.data_breaches or 0,
        }
    }


@router.get("/severity-trend")
def get_severity_trend(
    period: Optional[str] = Query(default="last_90_days"),
    group_by: Optional[str] = Query(default="month"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.detected_at, Incident.severity)
    if start:
        query = query.filter(Incident.detected_at >= start)
    rows = query.filter(Incident.detected_at.isnot(None)).all()

    buckets = {}
    for detected_at, severity in rows:
        key = bucket_key(detected_at, group_by)
        buckets.setdefault(key, {}).setdefault(severity or "medium", 0)
        buckets[key][severity or "medium"] += 1

    labels = sorted(buckets.keys())
    severities = ["critical", "high", "medium", "low", "info"]
    datasets = [
        {
            "label": sev.capitalize(),
            "color": SEVERITY_COLORS[sev],
            "data": [buckets.get(label, {}).get(sev, 0) for label in labels],
        }
        for sev in severities
    ]

    return {"labels": labels, "datasets": datasets}


@router.get("/false-positive-trend")
def get_false_positive_trend(
    period: Optional[str] = Query(default="last_90_days"),
    group_by: Optional[str] = Query(default="month"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.detected_at, Incident.false_positive)
    if start:
        query = query.filter(Incident.detected_at >= start)
    rows = query.filter(Incident.detected_at.isnot(None)).all()

    totals, fps = {}, {}
    for detected_at, false_positive in rows:
        key = bucket_key(detected_at, group_by)
        totals[key] = totals.get(key, 0) + 1
        if false_positive:
            fps[key] = fps.get(key, 0) + 1

    labels = sorted(totals.keys())
    fp_rates = [round((fps.get(label, 0) / totals[label] * 100) if totals[label] else 0, 2) for label in labels]

    return {"labels": labels, "fp_rates": fp_rates, "fp_target": settings.FALSE_POSITIVE_TARGET_PCT}


@router.get("/risk-distribution")
def get_risk_distribution(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.risk_score)
    if start:
        query = query.filter(Incident.detected_at >= start)
    scores = [r.risk_score for r in query.filter(Incident.risk_score.isnot(None)).all()]

    bucket_labels = [f"{i}-{i+1}" for i in range(10)]
    bucket_counts = [0] * 10
    for score in scores:
        idx = min(9, max(0, int(score)))
        bucket_counts[idx] += 1

    return {"labels": bucket_labels, "values": bucket_counts}


@router.get("/geo-distribution")
def get_geo_distribution(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.geo_country, func.count(Incident.id).label("count"))
    if start:
        query = query.filter(Incident.detected_at >= start)
    results = (
        query.group_by(Incident.geo_country)
        .order_by(func.count(Incident.id).desc())
        .limit(20)
        .all()
    )

    return {"data": [{"country": r.geo_country or "Unknown", "count": r.count} for r in results]}


@router.get("/response-times")
def get_response_times(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.detected_at, Incident.responded_at, Incident.resolved_at)
    if start:
        query = query.filter(Incident.detected_at >= start)
    rows = query.filter(Incident.detected_at.isnot(None)).all()

    mttd_values = sorted([
        (r.responded_at - r.detected_at).total_seconds() / 3600
        for r in rows if r.responded_at and r.responded_at > r.detected_at
    ])
    mttr_values = sorted([
        (r.resolved_at - r.detected_at).total_seconds() / 3600
        for r in rows if r.resolved_at and r.resolved_at > r.detected_at
    ])

    def stats(values):
        if not values:
            return {"avg": 0, "median": 0}
        return {
            "avg": round(sum(values) / len(values), 2),
            "median": round(values[len(values) // 2], 2),
        }

    return {"mttd": stats(mttd_values), "mttr": stats(mttr_values)}


@router.get("/source-tools")
def get_source_tools(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident.source_tool, func.count(Incident.id).label("count"))
    if start:
        query = query.filter(Incident.detected_at >= start)
    results = (
        query.group_by(Incident.source_tool)
        .order_by(func.count(Incident.id).desc())
        .limit(10)
        .all()
    )

    return {
        "labels": [r.source_tool or "Unknown" for r in results],
        "values": [r.count for r in results],
        "colors": ["#22D3EE"] * len(results),
    }


@router.get("/severity-source-heatmap")
def get_severity_source_heatmap(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    top_sources_query = db.query(Incident.source_tool, func.count(Incident.id).label("count"))
    if start:
        top_sources_query = top_sources_query.filter(Incident.detected_at >= start)
    top_sources = [
        r.source_tool for r in
        top_sources_query.filter(Incident.source_tool.isnot(None))
        .group_by(Incident.source_tool)
        .order_by(func.count(Incident.id).desc())
        .limit(8)
        .all()
    ]

    severities = ["critical", "high", "medium", "low", "info"]
    query = db.query(Incident.source_tool, Incident.severity, func.count(Incident.id).label("count"))
    if start:
        query = query.filter(Incident.detected_at >= start)
    results = (
        query.filter(Incident.source_tool.in_(top_sources))
        .group_by(Incident.source_tool, Incident.severity)
        .all()
    )

    cells = [
        {"source": r.source_tool, "severity": r.severity or "medium", "count": r.count}
        for r in results
    ]

    return {"sources": top_sources, "severities": severities, "cells": cells}


@router.get("/mitre-heatmap")
def get_mitre_heatmap(
    period: Optional[str] = Query(default="last_90_days"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.config import MITRE_TACTICS

    start = period_start(period)
    query = db.query(Incident.mitre_tactic, Incident.mitre_technique, func.count(Incident.id).label("count"))
    if start:
        query = query.filter(Incident.detected_at >= start)
    results = (
        query.filter(Incident.mitre_tactic.isnot(None))
        .group_by(Incident.mitre_tactic, Incident.mitre_technique)
        .all()
    )

    tactic_totals = {}
    tactic_techniques = {}
    for r in results:
        tactic_totals[r.mitre_tactic] = tactic_totals.get(r.mitre_tactic, 0) + r.count
        tactic_techniques.setdefault(r.mitre_tactic, []).append(
            {"name": r.mitre_technique or "Unknown", "count": r.count}
        )

    total_incidents = sum(tactic_totals.values())
    max_count = max(tactic_totals.values()) if tactic_totals else 0

    heat_colors = ["#0F1E3D", "#1D4ED8", "#2563EB", "#60A5FA", "#BFDBFE"]

    def color_for(count):
        if count == 0 or max_count == 0:
            return "#1A2235"  # theme's bg_card, matches "no incidents" cell
        ratio = count / max_count
        idx = min(4, int(ratio * 5))
        return heat_colors[idx]

    tactics_out = []
    for tactic in MITRE_TACTICS:
        total = tactic_totals.get(tactic, 0)
        techniques = sorted(tactic_techniques.get(tactic, []), key=lambda t: -t["count"])
        tactics_out.append({
            "tactic": tactic,
            "total": total,
            "color": color_for(total),
            "techniques": techniques,
        })

    return {
        "total_incidents": total_incidents,
        "covered_tactics": [t for t, c in tactic_totals.items() if c > 0],
        "tactics": tactics_out,
    }


@router.get("/analyst-performance")
def get_analyst_performance(
    period: Optional[str] = Query(default="last_90_days"),
    analyst: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = period_start(period)
    query = db.query(Incident)
    if start:
        query = query.filter(Incident.detected_at >= start)
    query = query.filter(Incident.assigned_analyst.isnot(None))
    if analyst:
        query = query.filter(Incident.assigned_analyst.ilike(f"%{analyst}%"))

    rows = query.with_entities(
        Incident.assigned_analyst,
        Incident.detected_at,
        Incident.responded_at,
        Incident.resolved_at,
        Incident.status,
        Incident.false_positive,
    ).all()

    per_analyst = {}
    for row in rows:
        name = row.assigned_analyst
        entry = per_analyst.setdefault(name, {
            "total_assigned": 0, "resolved": 0, "false_positives": 0,
            "mttd_values": [], "mttr_values": [],
        })
        entry["total_assigned"] += 1
        if row.status in ("resolved", "closed"):
            entry["resolved"] += 1
        if row.false_positive:
            entry["false_positives"] += 1
        if row.responded_at and row.detected_at and row.responded_at > row.detected_at:
            entry["mttd_values"].append((row.responded_at - row.detected_at).total_seconds() / 3600)
        if row.resolved_at and row.detected_at and row.resolved_at > row.detected_at:
            entry["mttr_values"].append((row.resolved_at - row.detected_at).total_seconds() / 3600)

    analysts_out = []
    for name, data in per_analyst.items():
        total = data["total_assigned"]
        analysts_out.append({
            "name": name,
            "total_assigned": total,
            "resolved": data["resolved"],
            "avg_mttd_hours": round(sum(data["mttd_values"]) / len(data["mttd_values"]), 2) if data["mttd_values"] else None,
            "avg_mttr_hours": round(sum(data["mttr_values"]) / len(data["mttr_values"]), 2) if data["mttr_values"] else None,
            "fp_rate": round((data["false_positives"] / total * 100) if total else 0, 2),
        })
    analysts_out.sort(key=lambda a: -a["total_assigned"])

    all_mttd = [v for a in analysts_out if a["avg_mttd_hours"] for v in [a["avg_mttd_hours"]]]
    all_mttr = [v for a in analysts_out if a["avg_mttr_hours"] for v in [a["avg_mttr_hours"]]]
    all_resolved = sum(a["resolved"] for a in analysts_out)
    all_total = sum(a["total_assigned"] for a in analysts_out)
    all_fp = sum(per_analyst[a["name"]]["false_positives"] for a in analysts_out)

    team_metrics = {
        "avg_mttd": round(sum(all_mttd) / len(all_mttd), 2) if all_mttd else 0,
        "avg_mttr": round(sum(all_mttr) / len(all_mttr), 2) if all_mttr else 0,
        "fp_rate": round((all_fp / all_total * 100) if all_total else 0, 2),
        "closure_rate": round((all_resolved / all_total * 100) if all_total else 0, 2),
    }

    return {
        "team_metrics": team_metrics,
        "analysts": analysts_out,
        # Flat parallel arrays too, since analyst_performance_bar() reads these
        # top-level keys directly rather than the per-analyst objects above.
        "analyst_names": [a["name"] for a in analysts_out],
        "total_assigned": [a["total_assigned"] for a in analysts_out],
        "resolved": [a["resolved"] for a in analysts_out],
    }