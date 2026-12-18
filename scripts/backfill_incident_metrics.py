
import sys
import random
import argparse
from pathlib import Path
from datetime import timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database.session import SessionLocal
from app.models.incident import Incident

ANALYSTS = ["alice.chen", "bob.martinez", "carol.singh", "david.okoye", "emma.rossi", "frank.muller"]
TEAMS = ["Tier 1 SOC", "Tier 2 SOC", "Incident Response", "Threat Hunting"]
COUNTRIES = ["United States", "India", "Germany", "United Kingdom", "Brazil", "Singapore", "Canada", "Netherlands", "Japan", "Australia"]

STATUS_WEIGHTS = {"open": 10, "in_progress": 15, "resolved": 50, "closed": 20, "false_positive": 5}


def weighted_choice(weights: dict):
    items = list(weights.keys())
    probs = list(weights.values())
    return random.choices(items, weights=probs, k=1)[0]


def backfill(dry_run: bool = False):
    db = SessionLocal()
    try:
        incidents = db.query(Incident).all()
        total = len(incidents)
        print(f"Found {total} incidents.")

        updated = 0
        for incident in incidents:
            changed = False

            if incident.status == "open" and incident.responded_at is None:
                # Only re-roll status/timestamps for incidents that look like
                # they were never touched by a richer import (status still
                # default "open" and no response timestamp at all).
                status = weighted_choice(STATUS_WEIGHTS)
                incident.status = status
                incident.false_positive = status == "false_positive" or (
                    incident.severity in ("low", "info") and random.random() < 0.15
                )

                mttd_minutes = random.choices(
                    [random.randint(5, 30), random.randint(31, 120), random.randint(121, 600)],
                    weights=[60, 30, 10],
                )[0]
                incident.responded_at = incident.detected_at + timedelta(minutes=mttd_minutes) if incident.detected_at else None

                if status in ("resolved", "closed"):
                    mttr_hours = random.choices(
                        [random.uniform(0.5, 4), random.uniform(4, 12), random.uniform(12, 72)],
                        weights=[55, 30, 15],
                    )[0]
                    incident.resolved_at = incident.detected_at + timedelta(hours=mttr_hours) if incident.detected_at else None

                incident.true_positive = not incident.false_positive
                changed = True

            if incident.assigned_analyst is None:
                incident.assigned_analyst = random.choice(ANALYSTS)
                incident.assigned_team = random.choice(TEAMS)
                changed = True

            if incident.risk_score is None:
                base = {"critical": 8, "high": 6, "medium": 4, "low": 2, "info": 1}.get(incident.severity, 4)
                incident.risk_score = round(min(10.0, max(0.0, base + random.uniform(-1.5, 1.5))), 1)
                changed = True

            if incident.geo_country is None:
                incident.geo_country = random.choice(COUNTRIES)
                changed = True

            if changed:
                updated += 1

        if dry_run:
            print(f"Dry run: would update {updated}/{total} incidents. No changes written.")
            db.rollback()
        else:
            db.commit()
            print(f"Updated {updated}/{total} incidents.")

    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Backfill missing operational fields on existing incidents")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without writing to the database")
    args = parser.parse_args()
    backfill(dry_run=args.dry_run)