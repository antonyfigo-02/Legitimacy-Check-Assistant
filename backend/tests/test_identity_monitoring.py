"""
IDGuard Identity Exposure & Impersonation Monitoring Acceptance Tests (Module 05).
Validates identity registration, consent enforcement, ownership verification (email & DNS challenge),
arbitrary identity scanning prevention, synthetic demonstration transparency,
zero raw secrets policy, explainable exposure risk scoring, remediation workflows,
threat alert deduplication, user isolation, and Right to Erasure.
"""
import pytest
from app.db import get_db_context
from app.services.identity_service import mask_identity_value, compute_identity_fingerprint


def register_and_login_user(client, email="identity_tester@example.com", password="SecureTesterPassword123!"):
    """Helper to register and log in a test user and obtain valid session & CSRF tokens."""
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Identity Test User",
            "email": email,
            "password": password,
            "confirm_password": password
        }
    )
    assert reg_res.status_code == 201

    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password}
    )
    assert login_res.status_code == 200
    csrf_token = login_res.get_json()["data"]["csrf_token"]
    user_data = login_res.get_json()["data"]["user"]
    return user_data, csrf_token


def test_identity_provider_status_and_synthetic_labeling(client):
    """Verifies that the breach provider diagnostic endpoint explicitly documents synthetic demo provenance."""
    res = client.get("/api/v1/identity/status")
    assert res.status_code == 200
    payload = res.get_json()
    assert payload["status"] == "success"
    data = payload["data"]
    assert "name" in data
    assert "is_synthetic" in data
    assert "notes" in data
    # In default demo configuration, synthetic mode must be True and documented
    assert data["is_synthetic"] is True
    assert "Demonstration" in data["name"] or "Synthetic" in data["name"]


def test_register_monitored_identity_requires_consent(client):
    """Verifies that registering an identity without explicit user consent is rejected with 400."""
    _, csrf_token = register_and_login_user(client, "consent_test@example.com")

    res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "monitored_user@example.com",
            "consent": False
        }
    )
    assert res.status_code == 400
    payload = res.get_json()
    assert "consent" in payload["message"].lower()


def test_register_monitored_email_generates_challenge_token(client):
    """Verifies email registration sets pending status, masked value, and 6-digit challenge token."""
    _, csrf_token = register_and_login_user(client, "email_test@example.com")

    res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "alex.morgan@example.com",
            "label": "Primary Personal Mail",
            "consent": True
        }
    )
    assert res.status_code == 201
    payload = res.get_json()
    data = payload["data"]
    assert data["asset_type"] == "email"
    assert data["verification_status"] == "pending"
    assert data["masked_value"].startswith("a***")
    assert data["masked_value"].endswith("@example.com")
    assert len(data["verification_token"]) == 6
    assert data["verification_token"].isdigit()
    assert data["monitoring_consent"] is True


def test_register_monitored_domain_generates_dns_challenge(client):
    """Verifies organizational domain registration generates a DNS TXT challenge token."""
    _, csrf_token = register_and_login_user(client, "domain_tester@example.com")

    res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "domain",
            "asset_value": "idguard-security.example",
            "label": "Corporate Domain",
            "consent": True
        }
    )
    assert res.status_code == 201
    payload = res.get_json()
    data = payload["data"]
    assert data["asset_type"] == "domain"
    assert data["verification_status"] == "pending"
    assert data["verification_token"].startswith("idguard-verification=")


def test_register_duplicate_identity_rejected(client):
    """Verifies registering the same identity twice under the same user account returns 400."""
    _, csrf_token = register_and_login_user(client, "dup_tester@example.com")

    # First registration
    res1 = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "duplicate.check@example.com",
            "consent": True
        }
    )
    assert res1.status_code == 201

    # Second registration should fail
    res2 = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "duplicate.check@example.com",
            "consent": True
        }
    )
    assert res2.status_code == 400
    assert "already registered" in res2.get_json()["message"]


def test_scan_unverified_identity_forbidden(client):
    """
    CRITICAL SECURITY CHECK:
    Verifies that scanning an unverified identity is strictly forbidden (HTTP 403),
    preventing unauthorized reconnaissance on third-party targets.
    """
    _, csrf_token = register_and_login_user(client, "unverified_scan@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "ceo.target@bigcorp.com",
            "consent": True
        }
    )
    identity_id = reg_res.get_json()["data"]["id"]

    # Attempt to scan unverified identity
    scan_res = client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert scan_res.status_code == 403
    payload = scan_res.get_json()
    assert "must be verified" in payload["message"].lower()


def test_verify_identity_ownership_success_and_failure(client):
    """Verifies identity ownership verification with valid token and rejection of invalid token."""
    _, csrf_token = register_and_login_user(client, "verify_test@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "verify_me@example.com",
            "consent": True
        }
    )
    identity_data = reg_res.get_json()["data"]
    identity_id = identity_data["id"]
    valid_token = identity_data["verification_token"]

    # Invalid token test
    bad_res = client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": "999999_wrong_token"}
    )
    assert bad_res.status_code == 400

    # Valid token test
    good_res = client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": valid_token}
    )
    assert good_res.status_code == 200
    verified_data = good_res.get_json()["data"]
    assert verified_data["verification_status"] == "verified"
    assert verified_data["verified_at"] is not None


def test_scan_verified_identity_discovers_breaches_and_calculates_score(client):
    """Verifies that scanning a verified identity discovers breaches, creates records, and computes exposure score."""
    _, csrf_token = register_and_login_user(client, "scanner_test@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "asset_type": "email",
            "asset_value": "alex.morgan.leak@example.com",
            "consent": True
        }
    )
    identity_id = reg_res.get_json()["data"]["id"]
    token = reg_res.get_json()["data"]["verification_token"]

    # Verify identity
    client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": token}
    )

    # Perform scan
    scan_res = client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()["data"]
    assert scan_data["exposures_count"] > 0
    assert scan_data["exposure_score"] > 0.0
    assert scan_data["risk_tier"] in ("medium", "high", "critical")
    assert len(scan_data["causal_factors"]) > 0
    assert len(scan_data["remediation_recommendations"]) > 0
    assert scan_data["provider"]["is_synthetic"] is True

    # Check updated monitored identity in list
    mon_res = client.get("/api/v1/identity/monitored")
    assert mon_res.status_code == 200
    mon_list = mon_res.get_json()["data"]
    matched = [i for i in mon_list if i["id"] == identity_id][0]
    assert matched["exposure_count"] == scan_data["exposures_count"]
    assert matched["status"] == "breached"


def test_zero_raw_secrets_policy_in_breach_records(client):
    """
    ZERO RAW SECRETS POLICY AUDIT:
    Verifies that breach records contain data classes and metadata only.
    Plaintext passwords, PINs, or raw banking credentials must NEVER be stored or exposed.
    """
    _, csrf_token = register_and_login_user(client, "zero_secrets_test@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={"asset_type": "email", "asset_value": "secrets.check.leak@example.com", "consent": True}
    )
    identity_id = reg_res.get_json()["data"]["id"]
    token = reg_res.get_json()["data"]["verification_token"]

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": token}
    )

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )

    exp_res = client.get("/api/v1/identity/exposures")
    assert exp_res.status_code == 200
    exposures = exp_res.get_json()["data"]
    assert len(exposures) > 0

    for exp in exposures:
        # Check that no field contains raw credentials
        assert "password" not in exp.get("raw_details", {})
        assert "pin" not in exp.get("raw_details", {})
        assert "cvv" not in exp.get("raw_details", {})
        # Data classes must only be metadata class names
        for dc in exp["exposed_data_classes"]:
            assert isinstance(dc, str)
            assert len(dc) < 80


def test_remediation_status_update_reduces_score(client):
    """Verifies that marking an exposure as resolved reduces composite exposure score."""
    _, csrf_token = register_and_login_user(client, "remediation_test@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={"asset_type": "email", "asset_value": "remediate.me.leak@example.com", "consent": True}
    )
    identity_id = reg_res.get_json()["data"]["id"]
    token = reg_res.get_json()["data"]["verification_token"]

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": token}
    )

    scan_res = client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )
    initial_score = scan_res.get_json()["data"]["exposure_score"]
    assert initial_score > 0.0

    exp_res = client.get(f"/api/v1/identity/exposures?monitored_identity_id={identity_id}")
    records = exp_res.get_json()["data"]
    assert len(records) > 0
    target_exp_id = records[0]["exposure_id"]

    # Mark as resolved
    patch_res = client.patch(
        f"/api/v1/identity/exposures/{target_exp_id}",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "remediation_status": "resolved",
            "remediation_notes": "Rotated credentials and enabled FIDO2 security key."
        }
    )
    assert patch_res.status_code == 200
    updated_exp = patch_res.get_json()["data"]
    assert updated_exp["remediation_status"] == "resolved"
    assert updated_exp["is_resolved"] is True

    # Check updated monitored identity score
    mon_res = client.get("/api/v1/identity/monitored")
    updated_identity = [i for i in mon_res.get_json()["data"] if i["id"] == identity_id][0]
    assert updated_identity["current_exposure_score"] < initial_score


def test_threat_alert_creation_and_deduplication(client):
    """Verifies that scanning an identity dispatches alerts into threat_alerts and prevents duplicate alerts."""
    user_data, csrf_token = register_and_login_user(client, "alert_test@example.com")
    user_id = user_data["id"]

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={"asset_type": "email", "asset_value": "alert.trigger.leak@example.com", "consent": True}
    )
    identity_id = reg_res.get_json()["data"]["id"]
    token = reg_res.get_json()["data"]["verification_token"]

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": token}
    )

    # First scan
    client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM `threat_alerts` WHERE `user_id` = %s AND `module_source` = 'identity_exposure';",
                    (user_id,)
                )
                first_count = cur.fetchone()["cnt"]

    assert first_count > 0

    # Second scan should NOT create duplicate alerts for unchanged exposures
    client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM `threat_alerts` WHERE `user_id` = %s AND `module_source` = 'identity_exposure';",
                    (user_id,)
                )
                second_count = cur.fetchone()["cnt"]

    assert second_count == first_count


def test_right_to_erasure_soft_delete(client):
    """Verifies Right to Erasure: deleting a monitored identity soft deletes profile and breach records."""
    _, csrf_token = register_and_login_user(client, "erasure_test@example.com")

    reg_res = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_token},
        json={"asset_type": "email", "asset_value": "erasure.leak@example.com", "consent": True}
    )
    identity_id = reg_res.get_json()["data"]["id"]
    token = reg_res.get_json()["data"]["verification_token"]

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/verify",
        headers={"X-CSRF-Token": csrf_token},
        json={"verification_token": token}
    )

    client.post(
        f"/api/v1/identity/monitored/{identity_id}/scan",
        headers={"X-CSRF-Token": csrf_token}
    )

    # Delete identity
    del_res = client.delete(
        f"/api/v1/identity/monitored/{identity_id}",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert del_res.status_code == 200

    # Ensure it no longer appears in monitored list
    list_res = client.get("/api/v1/identity/monitored")
    remaining_ids = [i["id"] for i in list_res.get_json()["data"]]
    assert identity_id not in remaining_ids

    # Ensure exposures are also omitted
    exp_res = client.get("/api/v1/identity/exposures")
    assert len(exp_res.get_json()["data"]) == 0


def test_cross_user_isolation_on_identity_records(client):
    """
    CROSS-USER ISOLATION AUDIT:
    Verifies that User B cannot access, verify, scan, remediate, or delete User A's identity records.
    """
    # User A setup
    _, csrf_a = register_and_login_user(client, "user_a@example.com")
    res_a = client.post(
        "/api/v1/identity/monitored",
        headers={"X-CSRF-Token": csrf_a},
        json={"asset_type": "email", "asset_value": "user_a_leak@example.com", "consent": True}
    )
    identity_a_id = res_a.get_json()["data"]["id"]
    token_a = res_a.get_json()["data"]["verification_token"]

    # Verify and scan User A
    client.post(
        f"/api/v1/identity/monitored/{identity_a_id}/verify",
        headers={"X-CSRF-Token": csrf_a},
        json={"verification_token": token_a}
    )
    client.post(
        f"/api/v1/identity/monitored/{identity_a_id}/scan",
        headers={"X-CSRF-Token": csrf_a}
    )

    # User B setup
    _, csrf_b = register_and_login_user(client, "user_b@example.com")

    # User B tries to scan User A's identity
    scan_b = client.post(
        f"/api/v1/identity/monitored/{identity_a_id}/scan",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert scan_b.status_code in (404, 403)

    # User B tries to delete User A's identity
    del_b = client.delete(
        f"/api/v1/identity/monitored/{identity_a_id}",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert del_b.status_code == 404

    # User B lists exposures -> must be 0
    exp_b = client.get("/api/v1/identity/exposures")
    assert len(exp_b.get_json()["data"]) == 0


def test_impersonation_incident_submission_and_separation(client):
    """
    Verifies submitting an impersonation incident report.
    Checks that impersonation reports are recorded separately from confirmed breach records.
    """
    _, csrf_token = register_and_login_user(client, "impersonation_user@example.com")

    rep_res = client.post(
        "/api/v1/identity/impersonations",
        headers={"X-CSRF-Token": csrf_token},
        json={
            "target_platform": "LinkedIn",
            "impersonator_handle_url": "https://linkedin.com/in/fake-alex-morgan-ceo",
            "evidence_notes": "Fake executive profile requesting wire transfers via InMail."
        }
    )
    assert rep_res.status_code == 201
    rep_data = rep_res.get_json()["data"]
    assert rep_data["report_id"].startswith("IMP-")
    assert rep_data["target_platform"] == "LinkedIn"

    # Verify list of impersonations
    list_res = client.get("/api/v1/identity/impersonations")
    assert list_res.status_code == 200
    reports = list_res.get_json()["data"]
    assert len(reports) == 1
    assert reports[0]["report_id"] == rep_data["report_id"]

    # Verify that breach exposures list is still clean (separated storage)
    breach_res = client.get("/api/v1/identity/exposures")
    assert len(breach_res.get_json()["data"]) == 0


def test_csrf_protection_on_identity_endpoints(client):
    """Verifies that all state-changing identity endpoints require valid CSRF tokens."""
    _, valid_csrf = register_and_login_user(client, "csrf_identity_tester@example.com")

    # POST without CSRF token
    res1 = client.post(
        "/api/v1/identity/monitored",
        json={"asset_type": "email", "asset_value": "csrf_test@example.com", "consent": True}
    )
    assert res1.status_code == 403

    # PATCH without CSRF token
    res2 = client.patch(
        "/api/v1/identity/exposures/some-id",
        json={"remediation_status": "resolved"}
    )
    assert res2.status_code == 403

    # DELETE without CSRF token
    res3 = client.delete("/api/v1/identity/monitored/1")
    assert res3.status_code == 403
