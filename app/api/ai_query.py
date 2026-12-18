from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime, timedelta
import time
import logging

from app.database.session import get_db
from app.config import settings
from app.core.dependencies import get_current_user, require_permission
from app.models.user import User
from app.models.incident import Incident
from app.schemas.ai_query import (
    NLQueryRequest,
    NLQueryResponse,
    ExecutiveSummaryRequest,
    ExecutiveSummaryResponse,
    ThreatIntelRequest,
    ThreatIntelResponse,
    RemediationRequest,
    RemediationResponse,
    MaturityAssessmentRequest,
    MaturityAssessmentResponse,
    RiskScoreRequest,
    RiskScoreResponse,
    IncidentNarrativeRequest,
    IncidentNarrativeResponse,
    ComplianceMappingRequest,
    ComplianceMappingResponse,
)

router = APIRouter()
logger = logging.getLogger("soc_insight_ai.ai_query")


def parse_date_range(date_from: Optional[str], date_to: Optional[str]):
    now = datetime.utcnow()
    start = datetime.fromisoformat(date_from) if date_from else now - timedelta(days=90)
    end = datetime.fromisoformat(date_to) if date_to else now
    return start, end


def build_metrics_context(db: Session, start: datetime, end: datetime) -> dict:
    incidents = db.query(Incident).filter(Incident.detected_at.between(start, end)).all()
    total = len(incidents)
    if total == 0:
        return {"total": 0}

    critical = sum(1 for i in incidents if i.severity == "critical")
    high = sum(1 for i in incidents if i.severity == "high")
    false_positives = sum(1 for i in incidents if i.false_positive)
    resolved = sum(1 for i in incidents if i.status in ["resolved", "closed"])

    categories = {}
    for i in incidents:
        cat = i.attack_category or "Other"
        categories[cat] = categories.get(cat, 0) + 1
    top_categories = sorted(categories.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total": total,
        "critical": critical,
        "high": high,
        "false_positive_rate": round((false_positives / total * 100), 2),
        "closure_rate": round((resolved / total * 100), 2),
        "top_categories": top_categories,
    }


@router.post("/query", response_model=NLQueryResponse)
def natural_language_query(
    request: NLQueryRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("query_ai")),
):
    from app.services.ai.nl_query_engine import NLQueryEngine

    start_time = time.time()
    start, end = parse_date_range(request.date_from, request.date_to)

    engine = NLQueryEngine(db_session=db)
    result = engine.process_query(
        query=request.query,
        date_from=start,
        date_to=end,
        max_results=request.max_results,
        include_chart_data=request.include_chart_data,
    )

    processing_time = round((time.time() - start_time) * 1000, 2)

    return {
        "query": request.query,
        "intent": result.get("intent", "general"),
        "answer": result.get("answer", ""),
        "data": result.get("data"),
        "chart_data": result.get("chart_data") if request.include_chart_data else None,
        "suggestions": result.get("suggestions", []),
        "processing_time_ms": processing_time,
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/executive-summary", response_model=ExecutiveSummaryResponse)
def generate_executive_summary(
    request: ExecutiveSummaryRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.executive_summary import ExecutiveSummaryGenerator

    start, end = parse_date_range(request.date_from, request.date_to)
    metrics = build_metrics_context(db, start, end)

    generator = ExecutiveSummaryGenerator()
    result = generator.generate(
        metrics=metrics,
        period_label=request.period_label,
        audience=request.audience,
        max_words=request.max_words,
        tone=request.tone,
        include_metrics=request.include_metrics,
        include_threats=request.include_threats,
        include_recommendations=request.include_recommendations,
    )

    return {
        "summary": result.get("summary", ""),
        "key_metrics": metrics,
        "top_threats": result.get("top_threats", []),
        "critical_findings": result.get("critical_findings", []),
        "recommendations": result.get("recommendations", []),
        "risk_level": result.get("risk_level", "Medium"),
        "period": request.period_label,
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
        "word_count": len(result.get("summary", "").split()),
    }


@router.post("/threat-intelligence", response_model=ThreatIntelResponse)
def generate_threat_intelligence(
    request: ThreatIntelRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.threat_intelligence import ThreatIntelligenceGenerator

    start, end = parse_date_range(request.date_from, request.date_to)
    incidents = db.query(Incident).filter(Incident.detected_at.between(start, end)).all()

    generator = ThreatIntelligenceGenerator()
    result = generator.generate(
        incidents=incidents,
        focus_areas=request.focus_areas,
        include_mitre=request.include_mitre,
        include_iocs=request.include_iocs,
    )

    return {
        "threat_landscape": result.get("threat_landscape", ""),
        "top_threat_actors": result.get("top_threat_actors", []),
        "emerging_threats": result.get("emerging_threats", []),
        "mitre_tactic_insights": result.get("mitre_tactic_insights", []),
        "ioc_summary": result.get("ioc_summary"),
        "threat_severity_outlook": result.get("threat_severity_outlook", "Stable"),
        "recommended_hunts": result.get("recommended_hunts", []),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/remediation", response_model=RemediationResponse)
def generate_remediation_recommendations(
    request: RemediationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.remediation_engine import RemediationEngine

    start, end = parse_date_range(request.date_from, request.date_to)

    query = db.query(Incident).filter(Incident.detected_at.between(start, end))
    if request.incident_ids:
        query = query.filter(Incident.incident_id.in_(request.incident_ids))
    if request.attack_categories:
        query = query.filter(Incident.attack_category.in_(request.attack_categories))

    incidents = query.all()

    engine = RemediationEngine()
    result = engine.generate(
        incidents=incidents,
        focus=request.focus,
        priority=request.priority,
        include_quick_wins=request.include_quick_wins,
        include_long_term=request.include_long_term,
    )

    return {
        "total_recommendations": result.get("total_recommendations", 0),
        "quick_wins": result.get("quick_wins", []),
        "long_term_improvements": result.get("long_term_improvements", []),
        "critical_actions": result.get("critical_actions", []),
        "implementation_roadmap": result.get("implementation_roadmap", ""),
        "expected_posture_improvement": result.get("expected_posture_improvement"),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/maturity-assessment", response_model=MaturityAssessmentResponse)
def generate_maturity_assessment(
    request: MaturityAssessmentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.maturity_assessor import MaturityAssessor

    start, end = parse_date_range(request.date_from, request.date_to)
    metrics = build_metrics_context(db, start, end)

    assessor = MaturityAssessor()
    result = assessor.assess(
        metrics=metrics,
        include_roadmap=request.include_roadmap,
        include_benchmarks=request.include_benchmarks,
        target_level=request.target_level,
    )

    return {
        "overall_maturity_score": result.get("overall_maturity_score", 0),
        "overall_maturity_level": result.get("overall_maturity_level", "Initial"),
        "dimensions": result.get("dimensions", []),
        "assessment_narrative": result.get("assessment_narrative", ""),
        "benchmark_comparison": result.get("benchmark_comparison"),
        "improvement_roadmap": result.get("improvement_roadmap"),
        "target_level": request.target_level,
        "estimated_time_to_target": result.get("estimated_time_to_target"),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/risk-score", response_model=RiskScoreResponse)
def generate_risk_score(
    request: RiskScoreRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.risk_scorer import RiskScorer

    if request.incident_id:
        incident = db.query(Incident).filter(Incident.incident_id == request.incident_id).first()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        incidents = [incident]
    else:
        start, end = parse_date_range(request.date_from, request.date_to)
        incidents = db.query(Incident).filter(Incident.detected_at.between(start, end)).all()

    scorer = RiskScorer()
    result = scorer.score(incidents=incidents, include_trend=request.include_trend)

    return {
        "overall_risk_score": result.get("overall_risk_score", 0.0),
        "risk_level": result.get("risk_level", "Medium"),
        "risk_components": result.get("risk_components", {}),
        "top_risk_factors": result.get("top_risk_factors", []),
        "risk_trend": result.get("risk_trend"),
        "risk_narrative": result.get("risk_narrative", ""),
        "mitigation_priority": result.get("mitigation_priority", []),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/incident-narrative", response_model=IncidentNarrativeResponse)
def generate_incident_narrative(
    request: IncidentNarrativeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.narrative_generator import NarrativeGenerator

    incident = db.query(Incident).filter(Incident.incident_id == request.incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    generator = NarrativeGenerator()
    result = generator.generate(
        incident=incident,
        include_timeline=request.include_timeline,
        include_root_cause=request.include_root_cause,
        include_lessons_learned=request.include_lessons_learned,
        audience=request.audience,
    )

    return {
        "incident_id": request.incident_id,
        "narrative": result.get("narrative", ""),
        "timeline_summary": result.get("timeline_summary"),
        "root_cause_analysis": result.get("root_cause_analysis"),
        "impact_assessment": result.get("impact_assessment", ""),
        "lessons_learned": result.get("lessons_learned"),
        "prevention_steps": result.get("prevention_steps", []),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.post("/compliance-mapping", response_model=ComplianceMappingResponse)
def generate_compliance_mapping(
    request: ComplianceMappingRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_permission("view_ai_insights")),
):
    from app.services.ai.compliance_mapper import ComplianceMapper

    start, end = parse_date_range(request.date_from, request.date_to)
    incidents = db.query(Incident).filter(Incident.detected_at.between(start, end)).all()

    mapper = ComplianceMapper()
    result = mapper.map_compliance(
        incidents=incidents,
        frameworks=request.frameworks,
        include_gap_analysis=request.include_gap_analysis,
        include_remediation=request.include_remediation,
    )

    return {
        "frameworks_analyzed": request.frameworks,
        "mappings": result.get("mappings", []),
        "overall_compliance_score": result.get("overall_compliance_score", 0.0),
        "critical_gaps": result.get("critical_gaps", []),
        "compliance_narrative": result.get("compliance_narrative", ""),
        "remediation_priorities": result.get("remediation_priorities", []),
        "generated_at": datetime.utcnow(),
        "model_used": settings.GROQ_MODEL,
    }


@router.get("/suggested-queries")
def get_suggested_queries(current_user: User = Depends(get_current_user)):
    return {
        "suggestions": [
            "Generate a 6-month SOC report",
            "Show malware incidents from the last 30 days",
            "What is our detection efficiency?",
            "Provide recommendations to reduce false positives",
            "What are our top 5 attack categories this quarter?",
            "Show me critical incidents that are still open",
            "What is our current SOC maturity score?",
            "Compare this month's incidents to last month",
            "Which analyst has the highest resolution rate?",
            "Show MITRE ATT&CK technique coverage",
        ]
    }