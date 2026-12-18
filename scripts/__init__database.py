import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import inspect
from app.database.base import Base
from app.database.session import engine
from app.config import settings
from app.models.user import User
from app.models.incident import Incident
from app.models.alert import Alert
from app.models.upload import FileUpload
from app.models.report import Report
from app.models.report_schedule import ReportSchedule
from app.models.analyst_metrics import AnalystMetrics
from app.models.soc_metrics import SOCMetricsSnapshot
from app.models.threat_intel import ThreatIndicator, ThreatCampaign
from app.models.audit_log import AuditLog


def print_header(text: str):
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def create_directories():
    print_header("Creating storage directories")
    settings.create_directories()
    for directory in [settings.UPLOAD_DIR, settings.REPORTS_DIR, settings.EXPORTS_DIR, settings.SAMPLES_DIR, settings.MITRE_DIR]:
        status = "exists" if directory.exists() else "FAILED"
        print(f"  [{status}] {directory}")


def create_tables():
    print_header("Creating database tables")
    Base.metadata.create_all(bind=engine)

    inspector = inspect(engine)
    table_names = inspector.get_table_names()

    expected_tables = [
        "users", "incidents", "alerts", "file_uploads", "reports",
        "report_schedules", "analyst_metrics", "soc_metrics_snapshots",
        "threat_indicators", "threat_campaigns", "audit_logs",
    ]

    for table in expected_tables:
        status = "created" if table in table_names else "MISSING"
        print(f"  [{status}] {table}")

    return all(t in table_names for t in expected_tables)


def verify_database_connection():
    print_header("Verifying database connection")
    try:
        with engine.connect() as conn:
            print(f"  [connected] {settings.DATABASE_URL}")
            return True
    except Exception as e:
        print(f"  [FAILED] Could not connect to database: {e}")
        return False


def print_summary(success: bool):
    print_header("Initialization Summary")
    if success:
        print("  Database initialized successfully.")
        print(f"  Database URL: {settings.DATABASE_URL}")
        print("\n  Next steps:")
        print("    1. Run: python scripts/create_admin_user.py")
        print("    2. Run: python scripts/seed_mitre_data.py")
        print("    3. Run: python scripts/generate_sample_data.py (optional)")
        print("    4. Start the app: python run.py")
    else:
        print("  Database initialization encountered errors. Review output above.")
    print()


def main():
    print_header("SOC Insight AI - Database Initialization")
    print(f"  Target database: {settings.DATABASE_URL}")

    if not verify_database_connection():
        sys.exit(1)

    create_directories()
    success = create_tables()

    print_summary(success)

    if not success:
        sys.exit(1)


if __name__ == "__main__":
    main()