import pytest
import os
import tempfile
from datetime import datetime, timedelta

os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mktemp(suffix='.db')}"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.database.base import Base
from app.database.session import get_db
from app.core.security import get_password_hash
from app.models.user import User
from app.models.incident import Incident


TEST_DB_PATH = tempfile.mktemp(suffix=".db")
TEST_DATABASE_URL = f"sqlite:///{TEST_DB_PATH}"
engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    admin_user = User(
        username="admin_test",
        email="admin@test.com",
        full_name="Admin Test User",
        hashed_password=get_password_hash("TestPass123"),
        role="admin",
        is_active=True,
        is_locked=False,
        failed_login_attempts=0,
        created_at=datetime.utcnow(),
    )
    analyst_user = User(
        username="analyst_test",
        email="analyst@test.com",
        full_name="Analyst Test User",
        hashed_password=get_password_hash("TestPass123"),
        role="soc_analyst",
        is_active=True,
        is_locked=False,
        failed_login_attempts=0,
        created_at=datetime.utcnow(),
    )
    inactive_user = User(
        username="inactive_test",
        email="inactive@test.com",
        full_name="Inactive Test User",
        hashed_password=get_password_hash("TestPass123"),
        role="viewer",
        is_active=False,
        is_locked=False,
        failed_login_attempts=0,
        created_at=datetime.utcnow(),
    )
    db.add_all([admin_user, analyst_user, inactive_user])
    db.commit()

    for i in range(20):
        incident = Incident(
            incident_id=f"TEST-INC-{i:04d}",
            title=f"Test Security Incident {i}",
            description="Automated test incident",
            severity=["critical", "high", "medium", "low"][i % 4],
            status=["open", "in_progress", "resolved", "closed"][i % 4],
            attack_category=["Malware", "Phishing", "Brute Force"][i % 3],
            source_ip=f"10.0.0.{i}",
            affected_host=f"host-{i % 5}",
            assigned_analyst=f"analyst{i % 3}",
            false_positive=(i % 7 == 0),
            true_positive=not (i % 7 == 0),
            detected_at=datetime.utcnow() - timedelta(days=i),
            created_at=datetime.utcnow(),
        )
        db.add(incident)
    db.commit()
    db.close()

    yield

    Base.metadata.drop_all(bind=engine)
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def admin_token(client):
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "admin_test", "password": "TestPass123"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest.fixture(scope="module")
def analyst_token(client):
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "analyst_test", "password": "TestPass123"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest.fixture
def admin_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def analyst_headers(analyst_token):
    return {"Authorization": f"Bearer {analyst_token}"}


class TestHealthEndpoints:

    def test_root_endpoint(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert response.json()["app"] == "SOC Insight AI"

    def test_health_check(self, client):
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.json()["status"] in ["healthy", "degraded"]

    def test_app_info(self, client):
        response = client.get("/api/v1/info")
        assert response.status_code == 200
        data = response.json()
        assert "supported_formats" in data
        assert "report_types" in data


class TestAuthentication:

    def test_login_success(self, client):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "admin_test", "password": "TestPass123"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert data["user"]["username"] == "admin_test"
        assert data["user"]["role"] == "admin"

    def test_login_wrong_password_fails(self, client):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "admin_test", "password": "WrongPassword"},
        )
        assert response.status_code == 401

    def test_login_nonexistent_user_fails(self, client):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "ghost_user", "password": "AnyPassword123"},
        )
        assert response.status_code == 401

    def test_login_inactive_user_forbidden(self, client):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "inactive_test", "password": "TestPass123"},
        )
        assert response.status_code == 403

    def test_login_json_endpoint(self, client):
        response = client.post(
            "/api/v1/auth/login/json",
            json={"username": "admin_test", "password": "TestPass123"},
        )
        assert response.status_code == 200
        assert "access_token" in response.json()

    def test_get_current_user_profile(self, client, admin_headers):
        response = client.get("/api/v1/auth/me", headers=admin_headers)
        assert response.status_code == 200
        assert response.json()["username"] == "admin_test"

    def test_get_profile_without_token_fails(self, client):
        response = client.get("/api/v1/auth/me")
        assert response.status_code == 401

    def test_get_profile_invalid_token_fails(self, client):
        response = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid_token_xyz"})
        assert response.status_code == 401

    def test_list_roles(self, client, admin_headers):
        response = client.get("/api/v1/auth/roles", headers=admin_headers)
        assert response.status_code == 200
        roles = response.json()["roles"]
        assert any(r["name"] == "admin" for r in roles)

    def test_logout(self, client, admin_headers):
        response = client.post("/api/v1/auth/logout", headers=admin_headers)
        assert response.status_code == 200


class TestRoleBasedAccess:

    def test_admin_can_list_users(self, client, admin_headers):
        response = client.get("/api/v1/auth/users", headers=admin_headers)
        assert response.status_code == 200

    def test_analyst_cannot_list_users(self, client, analyst_headers):
        response = client.get("/api/v1/auth/users", headers=analyst_headers)
        assert response.status_code == 403

    def test_analyst_cannot_register_users(self, client, analyst_headers):
        response = client.post(
            "/api/v1/auth/register",
            headers=analyst_headers,
            json={
                "username": "newuser", "email": "new@test.com", "full_name": "New User",
                "password": "Password123", "role": "viewer",
            },
        )
        assert response.status_code == 403

    def test_admin_can_register_user(self, client, admin_headers):
        response = client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": "registered_user", "email": "registered@test.com",
                "full_name": "Registered User", "password": "Password123", "role": "soc_analyst",
            },
        )
        assert response.status_code == 201
        assert response.json()["username"] == "registered_user"

    def test_register_duplicate_username_fails(self, client, admin_headers):
        client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": "dup_user", "email": "dup1@test.com",
                "full_name": "Dup User", "password": "Password123", "role": "viewer",
            },
        )
        response = client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": "dup_user", "email": "dup2@test.com",
                "full_name": "Dup User 2", "password": "Password123", "role": "viewer",
            },
        )
        assert response.status_code == 409


class TestDashboardEndpoints:

    def test_dashboard_summary(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/summary", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert "incident_counts" in data
        assert "kpi_metrics" in data
        assert data["incident_counts"]["total"] == 20

    def test_dashboard_summary_requires_auth(self, client):
        response = client.get("/api/v1/dashboard/summary")
        assert response.status_code == 401

    def test_severity_distribution(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/severity-distribution", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 20
        assert "critical" in data["distribution"]

    def test_monthly_trends(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/monthly-trends?months=3", headers=analyst_headers)
        assert response.status_code == 200
        assert "data" in response.json()

    def test_attack_categories(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/attack-categories", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert data["total_incidents"] == 20
        assert len(data["categories"]) > 0

    def test_analyst_workload(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/analyst-workload", headers=analyst_headers)
        assert response.status_code == 200
        assert "analysts" in response.json()

    def test_recent_incidents(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/recent-incidents?limit=5", headers=analyst_headers)
        assert response.status_code == 200
        assert len(response.json()["incidents"]) == 5

    def test_recent_incidents_filtered_by_severity(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/recent-incidents?severity=critical", headers=analyst_headers)
        assert response.status_code == 200
        for incident in response.json()["incidents"]:
            assert incident["severity"] == "critical"

    def test_performance_scores(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/performance-scores", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert 0 <= data["security_posture_score"] <= 100
        assert data["grade"] in ["A", "B", "C", "D", "F"]

    def test_heatmap(self, client, analyst_headers):
        response = client.get("/api/v1/dashboard/heatmap", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert len(data["matrix"]) == 7
        assert len(data["matrix"][0]) == 24


class TestIncidentEndpoints:

    def test_list_incidents(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/", headers=analyst_headers)
        assert response.status_code == 200
        assert response.json()["total"] == 20

    def test_list_incidents_filter_by_severity(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/?severity=critical", headers=analyst_headers)
        assert response.status_code == 200
        for incident in response.json()["incidents"]:
            assert incident["severity"] == "critical"

    def test_get_single_incident(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/TEST-INC-0000", headers=analyst_headers)
        assert response.status_code == 200
        assert response.json()["incident_id"] == "TEST-INC-0000"

    def test_get_nonexistent_incident_404(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/DOES-NOT-EXIST", headers=analyst_headers)
        assert response.status_code == 404

    def test_create_incident(self, client, analyst_headers):
        response = client.post(
            "/api/v1/incidents/",
            headers=analyst_headers,
            json={
                "title": "New test incident",
                "severity": "high",
                "status": "open",
                "attack_category": "Malware",
            },
        )
        assert response.status_code == 201
        assert response.json()["title"] == "New test incident"

    def test_update_incident(self, client, analyst_headers):
        response = client.put(
            "/api/v1/incidents/TEST-INC-0001",
            headers=analyst_headers,
            json={"status": "resolved"},
        )
        assert response.status_code == 200
        assert response.json()["status"] == "resolved"

    def test_mark_false_positive(self, client, analyst_headers):
        response = client.post(
            "/api/v1/incidents/TEST-INC-0002/mark-false-positive",
            headers=analyst_headers,
        )
        assert response.status_code == 200

    def test_close_incident(self, client, analyst_headers):
        response = client.post(
            "/api/v1/incidents/TEST-INC-0003/close",
            headers=analyst_headers,
        )
        assert response.status_code == 200

    def test_get_incident_timeline(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/TEST-INC-0000/timeline", headers=analyst_headers)
        assert response.status_code == 200
        assert "events" in response.json()

    def test_get_categories_list(self, client, analyst_headers):
        response = client.get("/api/v1/incidents/categories/list", headers=analyst_headers)
        assert response.status_code == 200
        assert "categories" in response.json()


class TestAnalyticsEndpoints:

    def test_false_positive_rate(self, client, analyst_headers):
        response = client.get("/api/v1/analytics/false-positive-rate", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert "false_positive_rate" in data

    def test_detection_efficiency(self, client, analyst_headers):
        response = client.get("/api/v1/analytics/detection-efficiency", headers=analyst_headers)
        assert response.status_code == 200
        assert "detection_rate" in response.json()

    def test_response_efficiency(self, client, analyst_headers):
        response = client.get("/api/v1/analytics/response-efficiency", headers=analyst_headers)
        assert response.status_code == 200
        assert "closure_rate" in response.json()

    def test_incident_closure_rate(self, client, analyst_headers):
        response = client.get("/api/v1/analytics/incident-closure-rate", headers=analyst_headers)
        assert response.status_code == 200
        assert response.json()["total_incidents"] >= 20

    def test_risk_assessment(self, client, analyst_headers):
        response = client.get("/api/v1/analytics/risk-assessment", headers=analyst_headers)
        assert response.status_code == 200
        assert "overall_risk_score" in response.json()


class TestUploadEndpoints:

    def test_supported_formats(self, client, analyst_headers):
        response = client.get("/api/v1/upload/supported-formats", headers=analyst_headers)
        assert response.status_code == 200
        assert len(response.json()["supported_formats"]) > 0

    def test_upload_csv_file(self, client, analyst_headers):
        csv_content = b"timestamp,severity,title\n2026-01-15,high,Test Upload Incident\n"
        response = client.post(
            "/api/v1/upload/",
            headers=analyst_headers,
            files={"file": ("test.csv", csv_content, "text/csv")},
        )
        assert response.status_code == 202
        assert "upload_id" in response.json()

    def test_upload_invalid_extension_rejected(self, client, analyst_headers):
        response = client.post(
            "/api/v1/upload/",
            headers=analyst_headers,
            files={"file": ("test.exe", b"binary content", "application/octet-stream")},
        )
        assert response.status_code == 400

    def test_upload_history(self, client, analyst_headers):
        response = client.get("/api/v1/upload/history", headers=analyst_headers)
        assert response.status_code == 200


class TestAIQueryEndpoints:

    def test_suggested_queries(self, client, analyst_headers):
        response = client.get("/api/v1/ai/suggested-queries", headers=analyst_headers)
        assert response.status_code == 200
        assert len(response.json()["suggestions"]) > 0

    def test_natural_language_query(self, client, analyst_headers):
        response = client.post(
            "/api/v1/ai/query",
            headers=analyst_headers,
            json={"query": "What is our detection efficiency?"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "answer" in data
        assert data["intent"] == "detection_efficiency"

    def test_severity_breakdown_query(self, client, analyst_headers):
        response = client.post(
            "/api/v1/ai/query",
            headers=analyst_headers,
            json={"query": "Show me severity breakdown"},
        )
        assert response.status_code == 200
        assert response.json()["intent"] == "severity_breakdown"


class TestReportEndpoints:

    def test_list_report_types(self, client, analyst_headers):
        response = client.get("/api/v1/reports/types/list", headers=analyst_headers)
        assert response.status_code == 200
        assert len(response.json()["report_types"]) == 5

    def test_generate_report_queued(self, client, admin_headers):
        response = client.post(
            "/api/v1/reports/generate",
            headers=admin_headers,
            json={"report_type": "quarterly_ir", "report_format": "pdf", "period_type": "quarterly"},
        )
        assert response.status_code == 202
        assert "report_id" in response.json()

    def test_generate_report_invalid_type_rejected(self, client, admin_headers):
        response = client.post(
            "/api/v1/reports/generate",
            headers=admin_headers,
            json={"report_type": "not_a_real_type", "report_format": "pdf"},
        )
        assert response.status_code == 422

    def test_list_reports(self, client, admin_headers):
        response = client.get("/api/v1/reports/", headers=admin_headers)
        assert response.status_code == 200


class TestExportEndpoints:

    def test_export_formats_list(self, client, analyst_headers):
        response = client.get("/api/v1/export/formats/list", headers=analyst_headers)
        assert response.status_code == 200
        assert len(response.json()["formats"]) > 0

    def test_export_incidents_csv(self, client, admin_headers):
        response = client.get("/api/v1/export/incidents/csv", headers=admin_headers)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")

    def test_export_incidents_json(self, client, admin_headers):
        response = client.get("/api/v1/export/incidents/json", headers=admin_headers)
        assert response.status_code == 200

    def test_export_incidents_excel(self, client, admin_headers):
        response = client.get("/api/v1/export/incidents/excel", headers=admin_headers)
        assert response.status_code == 200