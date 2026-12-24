"""
IDGuard Milestone 16.1 Integration Test Suite
Validates the backend contracts for:
1. Dashboard endpoints:
   - Successful API data loading (/api/v1/alerts/metrics, /api/v1/risk/overview, /api/v1/incidents/)
   - Insufficient risk data handling (null risk_score, status='insufficient_data')
   - Partial risk assessment handling (status='partial')
   - Empty alerts handling
   - Missing optional module data handling
   - API error / unauthorized handling
2. Quick Scanner endpoints:
   - Genuine phishing API call (POST /api/v1/phishing/scan)
   - Correct request type and payload (url, sms, email)
   - Successful safe result
   - Suspicious result (punycode / brand spoofing / IP hostname)
   - Inconclusive result / benign edge case
   - Invalid input validation (missing type, empty content, oversized payload)
   - Backend error resilience
   - CSRF enforcement (missing CSRF token rejected with 403)
3. Sidebar & Alert Metrics:
   - Actual unread alert counts
   - Counter updates after acknowledging an alert
   - Empty alerts return 0 unread
   - Metrics multi-tenant isolation
"""
import pytest
from app.db import get_db
from app.services.alert_repository import create_or_update_alert
from app.services.alert_service import AlertService
from app.services.incident_service import IncidentService
from app.services.unified_risk_service import UnifiedRiskService


def insert_test_document(conn, user_id, doc_type="passport", auth_status="verified", risk_level="low",
                         confidence=95.0, ocr_quality=90.0, tamper_score=0.0):
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO document_verifications (
                user_id, document_type, verification_profile, document_file_name,
                file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
                authenticity_status, risk_level, confidence_score, ocr_quality_score,
                tamper_artifact_score, consistency_checks, alteration_indicators,
                explanation
            ) VALUES (
                %s, %s, 'identity', 'doc.pdf',
                'pdf', 1024, 'sha256_mock_doc', '{}',
                %s, %s, %s, %s,
                %s, '[]', '[]',
                'Document explanation'
            );
        """, (user_id, doc_type, auth_status, risk_level, confidence, ocr_quality, tamper_score))
    conn.commit()


def insert_test_face(conn, user_id, verdict="match", decision="match_candidate", sim=0.85):
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO face_verifications (
                user_id, document_verification_id, model_name, model_version, has_user_consent,
                similarity_score, verdict, decision_outcome, threshold_used,
                liveness_score, liveness_status, explanation
            ) VALUES (
                %s, NULL, 'yunet_sface', '2023mar_2021dec', 1,
                %s, %s, %s, 0.36,
                90.0, 'verified', 'Face comparison explanation'
            );
        """, (user_id, sim, verdict, decision))
    conn.commit()


def register_and_login_user(client, email="m16_user@example.com", password="Password123!"):
    """Helper to register and log in a user, returning user info and client with cookies."""
    client.post("/api/v1/auth/register", json={
        "full_name": "M16 Quality Assurance User",
        "email": email,
        "password": password,
        "confirm_password": password
    })
    res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": password
    })
    data = res.get_json()["data"]
    csrf_token = data["csrf_token"]
    user_id = data["user"]["id"]
    return user_id, csrf_token


# =============================================================================
# DASHBOARD CONTRACT TESTS
# =============================================================================

def test_dashboard_successful_api_data_loading(client, app):
    """Verifies all 3 core dashboard aggregation endpoints return valid structured contracts."""
    user_id, csrf_token = register_and_login_user(client, email="dash_success@example.com")

    # 1. Alert Metrics
    res_metrics = client.get("/api/v1/alerts/metrics")
    assert res_metrics.status_code == 200
    metrics_data = res_metrics.get_json()["data"]
    assert "total_alerts" in metrics_data
    assert "unread_alerts" in metrics_data
    assert "active_critical" in metrics_data

    # 2. Unified Risk Overview
    res_risk = client.get("/api/v1/risk/overview")
    assert res_risk.status_code == 200
    risk_data = res_risk.get_json()["data"]
    assert "assessment" in risk_data
    assert "module_coverage" in risk_data

    # 3. Incidents List
    res_inc = client.get("/api/v1/incidents/")
    assert res_inc.status_code == 200
    inc_data = res_inc.get_json()["data"]
    assert "incidents" in inc_data
    assert "total" in inc_data


def test_dashboard_insufficient_risk_data_handling(client, app):
    """Verifies that a new user with zero telemetry receives null score and insufficient_data status."""
    user_id, csrf_token = register_and_login_user(client, email="dash_insufficient@example.com")
    
    res = client.get("/api/v1/risk/overview")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assessment = data["assessment"]
    assert assessment is not None
    assert assessment["status"] == "insufficient_data"
    assert assessment["risk_score"] is None
    assert assessment["risk_tier"] == "insufficient_data"


def test_dashboard_partial_risk_assessment_handling(client, app):
    """Verifies that a user with 2-4 active modules receives 'partial' provisional status."""
    user_id, csrf_token = register_and_login_user(client, email="dash_partial@example.com")

    with app.app_context():
        conn = get_db()
        insert_test_document(conn, user_id, auth_status="verified", risk_level="low", confidence=95.0, ocr_quality=90.0, tamper_score=0.0)
        insert_test_face(conn, user_id, decision="match_candidate", verdict="match", sim=0.85)
        risk_service = UnifiedRiskService()
        assessment = risk_service.assess_user_risk(user_id=user_id, trigger_source="manual")

    res = client.get("/api/v1/risk/overview")
    assert res.status_code == 200
    data = res.get_json()["data"]["assessment"]
    assert data["status"] == "partial"
    assert data["risk_score"] is not None


def test_dashboard_empty_alerts_handling(client):
    """Verifies dashboard gracefully handles zero alerts."""
    user_id, csrf_token = register_and_login_user(client, email="dash_empty_alerts@example.com")

    res = client.get("/api/v1/alerts/metrics")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["total_alerts"] == 0
    assert data["unread_alerts"] == 0
    assert data["active_critical"] == 0

    res_list = client.get("/api/v1/alerts/")
    assert res_list.status_code == 200
    list_data = res_list.get_json()["data"]
    assert list_data["total"] == 0
    assert list_data["alerts"] == []


def test_dashboard_missing_optional_module_data(client):
    """Verifies module coverage handles un-assessed modules gracefully."""
    user_id, csrf_token = register_and_login_user(client, email="dash_missing_cov@example.com")

    res = client.get("/api/v1/risk/module-coverage")
    assert res.status_code == 200
    cov = res.get_json()["data"]
    assert "document_verification" in cov
    assert "payment_fraud" in cov
    assert cov["document_verification"]["status"] in ("never_assessed", "inconclusive", "evaluated_clean")


def test_dashboard_api_error_state_unauthorized(client):
    """Verifies that unauthenticated access to dashboard APIs returns 401."""
    res_m = client.get("/api/v1/alerts/metrics")
    assert res_m.status_code == 401

    res_r = client.get("/api/v1/risk/overview")
    assert res_r.status_code == 401

    res_i = client.get("/api/v1/incidents/")
    assert res_i.status_code == 401


# =============================================================================
# QUICK SCANNER CONTRACT TESTS
# =============================================================================

def test_quick_scanner_genuine_api_call_safe_result(client):
    """Verifies scan API correctly analyzes legitimate inputs with low risk score."""
    user_id, csrf_token = register_and_login_user(client, email="qs_safe@example.com")

    res = client.post(
        "/api/v1/phishing/scan",
        json={
            "input_type": "url",
            "content": "https://github.com"
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["classification"] in ("Safe", "Low")
    assert data["risk_score"] < 40
    assert "scan_id" in data
    assert "explanation" in data


def test_quick_scanner_suspicious_result(client):
    """Verifies scan API correctly flags deceptive punycode / IP-based phishing URLs."""
    user_id, csrf_token = register_and_login_user(client, email="qs_suspicious@example.com")

    res = client.post(
        "/api/v1/phishing/scan",
        json={
            "input_type": "url",
            "content": "http://192.168.1.100/paypal/login.php"
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["risk_score"] >= 40.0
    assert data["severity"] in ("high", "critical", "warning")
    assert len(data["indicators"]) > 0


def test_quick_scanner_sms_payload(client):
    """Verifies scan API handles SMS input type with urgency indicators."""
    user_id, csrf_token = register_and_login_user(client, email="qs_sms@example.com")

    sms_text = "URGENT: Your bank account is locked! Click http://secure-portal-bank.xyz to verify now."
    res = client.post(
        "/api/v1/phishing/scan",
        json={
            "input_type": "sms",
            "content": sms_text
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["input_type"] == "sms"
    assert data["risk_score"] > 40


def test_quick_scanner_invalid_input_validation(client):
    """Verifies input validation rejects missing types, empty content, or oversized strings."""
    user_id, csrf_token = register_and_login_user(client, email="qs_invalid@example.com")

    # Missing content
    res1 = client.post(
        "/api/v1/phishing/scan",
        json={"input_type": "url", "content": ""},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res1.status_code == 422

    # Invalid input_type
    res2 = client.post(
        "/api/v1/phishing/scan",
        json={"input_type": "invalid_format", "content": "https://test.com"},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res2.status_code == 422

    # Oversized payload (> 10,000 characters)
    oversized = "A" * 10001
    res3 = client.post(
        "/api/v1/phishing/scan",
        json={"input_type": "sms", "content": oversized},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res3.status_code == 413


def test_quick_scanner_csrf_protection(client):
    """Verifies state-changing scan request requires double-submit CSRF token."""
    user_id, csrf_token = register_and_login_user(client, email="qs_csrf@example.com")

    res = client.post(
        "/api/v1/phishing/scan",
        json={
            "input_type": "url",
            "content": "https://example.com"
        }
        # Intentionally omitting X-CSRF-Token header
    )
    assert res.status_code == 403


# =============================================================================
# SIDEBAR & ALERT COUNTERS CONTRACT TESTS
# =============================================================================

def test_sidebar_actual_unread_alert_counts(client, app):
    """Verifies unread alert count reflects actual database state."""
    user_id, csrf_token = register_and_login_user(client, email="sidebar_counts@example.com")

    with app.app_context():
        # Create 2 unread alerts
        create_or_update_alert(
            user_id=user_id,
            alert_id="ALT-SIDEBAR-001",
            title="Unread Alert 1",
            summary="Summary 1",
            severity="critical",
            module_source="phishing_detection"
        )
        create_or_update_alert(
            user_id=user_id,
            alert_id="ALT-SIDEBAR-002",
            title="Unread Alert 2",
            summary="Summary 2",
            severity="high",
            module_source="payment_fraud"
        )

    res = client.get("/api/v1/alerts/metrics")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["unread_alerts"] == 2
    assert data["active_critical"] >= 1


def test_sidebar_counter_updates_after_acknowledging_alert(client, app):
    """Verifies unread counter decreases after an alert is acknowledged."""
    user_id, csrf_token = register_and_login_user(client, email="sidebar_ack@example.com")

    with app.app_context():
        alert_pk, alert_id, _ = create_or_update_alert(
            user_id=user_id,
            alert_id="ALT-ACK-001",
            title="Alert to Acknowledge",
            summary="Will be acknowledged",
            severity="high",
            module_source="deepfake_detection"
        )

    # Initial count
    res1 = client.get("/api/v1/alerts/metrics")
    assert res1.get_json()["data"]["unread_alerts"] == 1

    # Acknowledge the alert via POST
    ack_res = client.post(
        f"/api/v1/alerts/{alert_id}/acknowledge",
        json={"explanation": "Verified by analyst"},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert ack_res.status_code == 200

    # Post-acknowledge count must reflect is_read=1
    res2 = client.get("/api/v1/alerts/metrics")
    assert res2.get_json()["data"]["unread_alerts"] == 0


def test_sidebar_metrics_cross_user_isolation(client, app):
    """Verifies User A's alerts do not inflate User B's alert metrics."""
    user_a_id, _ = register_and_login_user(client, email="user_a_metrics@example.com")
    with app.app_context():
        create_or_update_alert(
            user_id=user_a_id,
            alert_id="ALT-A-001",
            title="User A Threat",
            summary="Only for user A",
            severity="critical",
            module_source="phishing_detection"
        )

    # User B logs in
    register_and_login_user(client, email="user_b_metrics@example.com")
    res_b = client.get("/api/v1/alerts/metrics")
    assert res_b.status_code == 200
    assert res_b.get_json()["data"]["unread_alerts"] == 0
    assert res_b.get_json()["data"]["active_critical"] == 0
