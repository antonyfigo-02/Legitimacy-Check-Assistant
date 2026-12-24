"""
IDGuard Global Search Test Suite (Milestone 16.1)
Tests:
1. Authentication enforcement (401 when unauthenticated)
2. Short query input handling (< 2 chars returns empty list)
3. Module navigation destination searching
4. Threat alerts matching
5. Incident cases matching
6. Phishing scans matching
7. Cross-user isolation (User A cannot see User B's alerts or incidents)
8. SQL injection resistance with parameterized statements
9. Safe result serialization (no passwords, hashes, tokens, biometric embeddings)
"""
import pytest
from app.services.alert_repository import create_or_update_alert
from app.services.incident_service import IncidentService


def register_and_login_user(client, email="search_user@example.com", password="Password123!"):
    """Helper to register and log in a user."""
    client.post("/api/v1/auth/register", json={
        "full_name": "Search Test User",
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


def test_search_unauthenticated_returns_401(client):
    """Verifies unauthenticated search is rejected."""
    res = client.get("/api/v1/search?q=phishing")
    assert res.status_code == 401
    assert res.get_json()["status"] == "error"


def test_search_short_query_returns_empty(client):
    """Verifies queries with less than 2 characters return empty list without querying DB."""
    register_and_login_user(client, email="short_q@example.com")
    res = client.get("/api/v1/search?q=a")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "success"
    assert data["count"] == 0
    assert data["data"] == []


def test_search_matches_platform_modules(client):
    """Verifies that navigation module catalog is matched."""
    register_and_login_user(client, email="modules_q@example.com")
    
    # Search for "phish"
    res = client.get("/api/v1/search?q=phish")
    assert res.status_code == 200
    items = res.get_json()["data"]
    assert any(item["type"] == "module" and item["destination"] == "phishing-detection" for item in items)

    # Search for "ocr"
    res = client.get("/api/v1/search?q=ocr")
    assert res.status_code == 200
    items = res.get_json()["data"]
    assert any(item["type"] == "module" and item["destination"] == "document-verification" for item in items)


def test_search_matches_user_alerts_and_incidents(client, app):
    """Verifies that alerts and incidents belonging to the user are searchable."""
    user_id, csrf_token = register_and_login_user(client, email="alert_inc_search@example.com")
    
    with app.app_context():
        # Create an alert
        create_or_update_alert(
            user_id=user_id,
            alert_id="ALT-SEARCH-001",
            title="Urgent Bank Phishing Domain Detected",
            summary="A deceptive domain spoofing internal banking portal was discovered.",
            severity="critical",
            module_source="phishing_detection"
        )

        # Create an incident
        incident_service = IncidentService()
        inc = incident_service.create_incident(
            user_id=user_id,
            title="Credential Harvester Campaign Alpha",
            category="phishing_attack",
            severity="critical",
            description="Coordinated smishing campaign targeting employee credentials."
        )

    # Search for "Urgent Bank"
    res = client.get("/api/v1/search?q=Urgent+Bank")
    assert res.status_code == 200
    items = res.get_json()["data"]
    assert any(item["type"] == "alert" and "Urgent Bank" in item["title"] for item in items)

    # Search for incident reference or title
    inc_num = inc.get("incident_number") or inc.get("incident_reference")
    res2 = client.get(f"/api/v1/search?q={inc_num}")
    assert res2.status_code == 200
    items2 = res2.get_json()["data"]
    assert any(item["type"] == "incident" and inc_num in item["title"] for item in items2)


def test_search_cross_user_isolation(client, app):
    """Verifies that User A cannot search or see User B's security events."""
    # User A creates alert
    user_a_id, _ = register_and_login_user(client, email="user_a_search@example.com")
    with app.app_context():
        create_or_update_alert(
            user_id=user_a_id,
            alert_id="ALT-USERA-SECRET",
            title="TopSecretUserA Transaction Spike Alert",
            summary="Confidential velocity anomaly for User A only.",
            severity="high",
            module_source="payment_fraud"
        )

    # User B logs in
    register_and_login_user(client, email="user_b_search@example.com")
    res = client.get("/api/v1/search?q=TopSecretUserA")
    assert res.status_code == 200
    items = res.get_json()["data"]
    # User B must NOT see User A's alert
    assert not any("TopSecretUserA" in item["title"] for item in items)


def test_search_sql_injection_resistance(client):
    """Verifies parameterized SQL prevents SQL injection exploits in search query."""
    register_and_login_user(client, email="sqli_search@example.com")
    
    sqli_payload = "' OR 1=1 -- "
    res = client.get(f"/api/v1/search?q={sqli_payload}")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "success"


def test_search_safe_serialization_no_sensitive_leaks(client, app):
    """Verifies search results do not serialize passwords, hashes, tokens, or private secrets."""
    user_id, _ = register_and_login_user(client, email="safe_serial@example.com")
    with app.app_context():
        create_or_update_alert(
            user_id=user_id,
            alert_id="ALT-SAFE-SERIAL",
            title="Multiple Failed Login Attempts for Admin",
            summary="User locked out after 5 consecutive password failures.",
            severity="critical",
            module_source="account_security"
        )

    res = client.get("/api/v1/search?q=Failed+Login")
    assert res.status_code == 200
    items = res.get_json()["data"]
    for item in items:
        # Must not contain secret fields
        assert "password" not in item
        assert "password_hash" not in item
        assert "session_token" not in item
        assert "device_token" not in item
        assert "embedding" not in item
