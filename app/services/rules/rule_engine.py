import logging
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.incident import Incident

logger = logging.getLogger("soc_insight_ai.rules")


class RuleEngine:
    """
    Lightweight, explainable correlation rules evaluated at ingestion time.
    Each rule looks at recent incidents already in the database (including
    the one just inserted) and escalates severity / tags MITRE mapping when
    a threshold is crossed within a rolling time window — the same idea
    Wazuh's rule correlation ("frequency rules") is built on, simplified to
    a handful of readable SQL queries instead of a full rule-matching DSL.
    """

    BRUTE_FORCE_WINDOW_MINUTES = 5
    BRUTE_FORCE_THRESHOLD = 5

    PORT_SCAN_WINDOW_MINUTES = 2
    PORT_SCAN_DISTINCT_PORT_THRESHOLD = 10

    AUTH_KEYWORDS = ["failed login", "authentication fail", "login fail", "invalid password", "auth failure"]

    def evaluate_and_apply(self, db: Session, incident: Incident) -> Optional[str]:
        """
        Runs all rules against a freshly inserted incident.
        Returns the rule name that fired, or None if nothing matched.
        Mutates and commits the incident in place when a rule fires.
        """
        if self._check_brute_force(db, incident):
            return "RULE-BRUTE-001: Repeated Authentication Failures"

        if self._check_port_scan(db, incident):
            return "RULE-SCAN-001: Port Scan Behavior"

        return None

    def _check_brute_force(self, db: Session, incident: Incident) -> bool:
        title = (incident.title or "").lower()
        description = (incident.description or "").lower()
        if not any(kw in title or kw in description for kw in self.AUTH_KEYWORDS):
            return False
        if not incident.source_ip:
            return False

        window_start = datetime.utcnow() - timedelta(minutes=self.BRUTE_FORCE_WINDOW_MINUTES)
        count = (
            db.query(func.count(Incident.id))
            .filter(
                Incident.source_ip == incident.source_ip,
                Incident.created_at >= window_start,
            )
            .scalar()
        )

        if count is not None and count >= self.BRUTE_FORCE_THRESHOLD:
            incident.severity = "critical"
            incident.priority = 1
            incident.attack_category = "Credential Access"
            incident.attack_subcategory = "Brute Force"
            incident.mitre_tactic = "Credential Access"
            incident.mitre_technique = "Brute Force"
            incident.mitre_technique_id = "T1110"
            incident.rule_id = "RULE-BRUTE-001"
            incident.rule_name = "Repeated Authentication Failures"
            incident.escalated = True
            incident.analyst_notes = (
                (incident.analyst_notes + "\n" if incident.analyst_notes else "")
                + f"Auto-escalated: {count} auth-failure events from {incident.source_ip} "
                f"within {self.BRUTE_FORCE_WINDOW_MINUTES} minutes."
            )
            db.commit()
            logger.warning(
                f"Brute-force rule fired for source_ip={incident.source_ip} "
                f"({count} events in {self.BRUTE_FORCE_WINDOW_MINUTES}m) — incident {incident.incident_id} escalated"
            )
            return True
        return False

    def _check_port_scan(self, db: Session, incident: Incident) -> bool:
        if not incident.source_ip or not incident.destination_port:
            return False

        window_start = datetime.utcnow() - timedelta(minutes=self.PORT_SCAN_WINDOW_MINUTES)
        distinct_ports = (
            db.query(func.count(func.distinct(Incident.destination_port)))
            .filter(
                Incident.source_ip == incident.source_ip,
                Incident.created_at >= window_start,
                Incident.destination_port.isnot(None),
            )
            .scalar()
        )

        if distinct_ports is not None and distinct_ports >= self.PORT_SCAN_DISTINCT_PORT_THRESHOLD:
            incident.severity = "high" if incident.severity not in ("critical",) else incident.severity
            incident.attack_category = "Reconnaissance"
            incident.attack_subcategory = "Port Scan"
            incident.mitre_tactic = "Reconnaissance"
            incident.mitre_technique = "Network Service Discovery"
            incident.mitre_technique_id = "T1046"
            incident.rule_id = "RULE-SCAN-001"
            incident.rule_name = "Port Scan Behavior"
            incident.escalated = True
            incident.analyst_notes = (
                (incident.analyst_notes + "\n" if incident.analyst_notes else "")
                + f"Auto-tagged: {distinct_ports} distinct destination ports from {incident.source_ip} "
                f"within {self.PORT_SCAN_WINDOW_MINUTES} minutes."
            )
            db.commit()
            logger.warning(
                f"Port-scan rule fired for source_ip={incident.source_ip} "
                f"({distinct_ports} distinct ports in {self.PORT_SCAN_WINDOW_MINUTES}m) — incident {incident.incident_id} tagged"
            )
            return True
        return False


rule_engine = RuleEngine()