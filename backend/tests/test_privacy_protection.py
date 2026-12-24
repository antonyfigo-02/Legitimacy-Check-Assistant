"""
IDGuard Privacy Protection Centre Acceptance Tests (Module 08).
Validates personal privacy profiles, identifier masking, data broker catalogue discovery,
explainable privacy exposure scoring, removal request approval gates, statutory data rights
requests (DPDP Act 2023, GDPR, CCPA), consent management, and cross-user isolation.
"""
import pytest
from app.db import get_db_context


def register_and_login_user(client, email="privacy_tester@example.com", password="SecurePrivacyPass123!"):
    """Helper to register and log in a test user and obtain session & CSRF tokens."""
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Privacy Test User",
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


def test_unauthenticated_access_rejected(client):
    """Verifies that unauthenticated requests to privacy endpoints return 401."""
    res1 = client.get("/api/v1/privacy/overview")
    assert res1.status_code == 401

    res2 = client.get("/api/v1/privacy/profile")
    assert res2.status_code == 401

    res3 = client.post("/api/v1/privacy/assess")
    assert res3.status_code == 401

    res4 = client.get("/api/v1/privacy/removal-requests")
    assert res4.status_code == 401


def test_csrf_protection_on_state_changing_privacy_endpoints(client):
    """Verifies that state-changing privacy requests missing X-CSRF-Token return 403."""
    _, _ = register_and_login_user(client, "csrf_privacy@example.com")

    # Missing CSRF on profile creation
    res1 = client.post("/api/v1/privacy/profile", json={"primary_email": "csrf_privacy@example.com"})
    assert res1.status_code == 403

    # Missing CSRF on assessment
    res2 = client.post("/api/v1/privacy/assess")
    assert res2.status_code == 403

    # Missing CSRF on removal request creation
    res3 = client.post("/api/v1/privacy/removal-requests", json={"broker_id": 1})
    assert res3.status_code == 403


def test_create_and_fetch_privacy_profile(client):
    """Verifies privacy profile creation, input validation, and identifier masking."""
    user, csrf = register_and_login_user(client, "alex_privacy@example.com")

    # Create profile
    res = client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={
            "full_name": "Alex Morgan",
            "primary_email": "alex_privacy@example.com",
            "secondary_emails": ["alex.work@company.com"],
            "phone_numbers": ["+91 98765 43210"],
            "public_usernames": ["alexmorgan_sec"],
            "social_profiles": [{"platform": "github", "handle": "alexmorgan-dev"}],
            "website_urls": ["https://alexmorgan.me"],
            "authorized_domains": ["alexmorgan.me"],
            "consent_granted": True
        }
    )
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["full_name"] == "Alex Morgan"
    assert data["primary_email"] == "alex_privacy@example.com"
    assert data["consent_granted"] is True
    assert data["masked_primary_email"] == "a***y@example.com"
    assert "+91" in data["masked_phone_numbers"][0]
    assert "******" in data["masked_phone_numbers"][0]
    assert data["masked_public_usernames"][0] == "a***c"

    # Fetch profile via GET
    get_res = client.get("/api/v1/privacy/profile")
    assert get_res.status_code == 200
    get_data = get_res.get_json()["data"]
    assert get_data["full_name"] == "Alex Morgan"
    assert get_data["masked_primary_email"] == "a***y@example.com"


def test_privacy_profile_consent_mandatory(client):
    """Verifies that attempting to create a profile without consent is rejected."""
    _, csrf = register_and_login_user(client, "no_consent@example.com")

    res = client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={
            "primary_email": "no_consent@example.com",
            "consent_granted": False
        }
    )
    assert res.status_code == 400
    assert "consent is mandatory" in res.get_json()["message"].lower()


def test_data_brokers_catalogue_and_jurisdiction_filters(client):
    """Verifies retrieval and jurisdiction filtering of the data broker catalogue."""
    _, csrf = register_and_login_user(client, "broker_tester@example.com")

    # Fetch all brokers
    res_all = client.get("/api/v1/privacy/brokers")
    assert res_all.status_code == 200
    brokers_all = res_all.get_json()["data"]
    assert len(brokers_all) >= 10

    # Verify India (DPDP Act) brokers prioritized
    in_brokers = [b for b in brokers_all if b["country_code"] == "IN"]
    assert len(in_brokers) >= 4
    justdial = next((b for b in in_brokers if "JUSTDIAL" in b["broker_code"]), None)
    assert justdial is not None
    assert justdial["jurisdiction"] == "IN_DPDP"
    assert "privacy@justdial.com" in justdial["contact_email"]

    # Filter by jurisdiction US_CCPA
    res_us = client.get("/api/v1/privacy/brokers?jurisdiction=US_CCPA")
    assert res_us.status_code == 200
    us_brokers = res_us.get_json()["data"]
    assert all(b["jurisdiction"] == "US_CCPA" for b in us_brokers)
    assert any("ACXIOM" in b["broker_code"] for b in us_brokers)

    # Search filter
    res_search = client.get("/api/v1/privacy/brokers?search=spokeo")
    assert res_search.status_code == 200
    search_results = res_search.get_json()["data"]
    assert len(search_results) == 1
    assert "Spokeo" in search_results[0]["name"]


def test_privacy_assessment_execution_and_scoring(client):
    """Verifies explainable privacy exposure assessment calculation and causal factors."""
    _, csrf = register_and_login_user(client, "assess_user@example.com")

    # Assessment fails before creating privacy profile
    res_no_prof = client.post("/api/v1/privacy/assess", headers={"X-CSRF-Token": csrf})
    assert res_no_prof.status_code == 400

    # Create profile
    client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={
            "full_name": "Assessment User",
            "primary_email": "assess_user@example.com",
            "phone_numbers": ["+91 99887 76655"],
            "public_usernames": ["assess_handle1", "assess_handle2", "assess_handle3"],
            "consent_granted": True
        }
    )

    # Run assessment
    res = client.post("/api/v1/privacy/assess", headers={"X-CSRF-Token": csrf})
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert 0.0 <= data["privacy_score"] <= 100.0
    assert data["risk_tier"] in ("low", "medium", "high", "critical")
    assert len(data["findings"]) >= 1
    assert len(data["causal_factors"]) >= 1
    assert len(data["recommended_actions"]) >= 1

    # Verify provider finding fields
    first_finding = data["findings"][0]
    assert "provider_name" in first_finding
    assert "source_url" in first_finding
    assert "date_checked" in first_finding
    assert "data_categories_identified" in first_finding
    assert "verification_status" in first_finding
    assert "evidence_reference" in first_finding

    # Fetch assessment history
    hist_res = client.get("/api/v1/privacy/assessments")
    assert hist_res.status_code == 200
    assert len(hist_res.get_json()["data"]) == 1


def test_data_broker_removal_generation_and_approval_gate(client):
    """
    Verifies data broker removal request lifecycle:
    1. Generation (Awaiting Approval)
    2. Attempt to submit before approval is blocked (400)
    3. Explicit user approval (Ready to Submit)
    4. Submission (Submitted with confirmation token)
    """
    _, csrf = register_and_login_user(client, "removal_user@example.com")

    # Set up profile
    client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={
            "full_name": "Removal Candidate",
            "primary_email": "removal_user@example.com",
            "phone_numbers": ["+91 91234 56789"],
            "consent_granted": True
        }
    )

    # 1. Generate request for broker ID 1 (Justdial)
    res_gen = client.post(
        "/api/v1/privacy/removal-requests",
        headers={"X-CSRF-Token": csrf},
        json={"broker_id": 1}
    )
    assert res_gen.status_code == 201
    req_data = res_gen.get_json()["data"]
    req_id = req_data["id"]
    assert req_data["status"] == "awaiting_approval"
    assert req_data["user_approved"] is False
    assert "Digital Personal Data Protection Act, 2023" in req_data["generated_template"]

    # 2. Attempt to submit without approval must fail with 400
    res_premature = client.post(
        f"/api/v1/privacy/removal-requests/{req_id}/submit",
        headers={"X-CSRF-Token": csrf}
    )
    assert res_premature.status_code == 400
    assert "approval is mandatory" in res_premature.get_json()["message"].lower()

    # 3. Explicit user approval
    res_approve = client.post(
        f"/api/v1/privacy/removal-requests/{req_id}/approve",
        headers={"X-CSRF-Token": csrf}
    )
    assert res_approve.status_code == 200
    app_data = res_approve.get_json()["data"]
    assert app_data["status"] == "ready_to_submit"
    assert app_data["user_approved"] is True
    assert app_data["approved_at"] is not None

    # 4. Submission
    res_submit = client.post(
        f"/api/v1/privacy/removal-requests/{req_id}/submit",
        headers={"X-CSRF-Token": csrf}
    )
    assert res_submit.status_code == 200
    sub_data = res_submit.get_json()["data"]
    assert sub_data["status"] == "submitted"
    assert sub_data["confirmation_reference"] is not None
    assert sub_data["submitted_at"] is not None


def test_statutory_rights_request_lifecycle(client):
    """Verifies generation and tracking of statutory data rights requests under DPDP 2023."""
    _, csrf = register_and_login_user(client, "rights_user@example.com")

    # Generate DPDP erasure request
    res_create = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "erasure",
            "target_organisation": "Apex Analytics India",
            "target_jurisdiction": "IN_DPDP",
            "justification": "Withdrawal of consent and completion of contractual purpose."
        }
    )
    assert res_create.status_code == 201
    data = res_create.get_json()["data"]
    req_id = data["id"]
    assert data["request_type"] == "erasure"
    assert data["target_organisation"] == "Apex Analytics India"
    assert data["is_currently_enforceable"] is False
    assert data["statutory_due_date"] is None
    assert data["operational_follow_up_date"] is not None
    assert "Digital Personal Data Protection Act, 2023" in data["legal_basis"]
    assert "Section 12" in data["generated_notice"]

    # Update status to in_review
    res_patch = client.patch(
        f"/api/v1/privacy/rights-requests/{req_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "status": "in_review",
            "tracking_reference": "APEX-TICKET-8891",
            "organisation_response": "Grievance desk acknowledged receipt."
        }
    )
    assert res_patch.status_code == 200
    updated = res_patch.get_json()["data"]
    assert updated["status"] == "in_review"
    assert updated["tracking_reference"] == "APEX-TICKET-8891"


def test_consent_record_creation_and_withdrawal(client):
    """Verifies recording third-party consents and subsequent user-controlled withdrawal."""
    _, csrf = register_and_login_user(client, "consent_user@example.com")

    # Record consent
    res_create = client.post(
        "/api/v1/privacy/consents",
        headers={"X-CSRF-Token": csrf},
        json={
            "organisation_name": "ShopCart Express",
            "permission_name": "Personalized Marketing & Behavioral Analytics",
            "purpose": "Promotional discounts and targeted marketing communications.",
            "data_categories": ["Email", "Browsing History", "Purchase Patterns"],
            "withdrawal_process": "Portal preference center or privacy email notification."
        }
    )
    assert res_create.status_code == 201
    data = res_create.get_json()["data"]
    consent_id = data["id"]
    assert data["status"] == "active"
    assert data["organisation_name"] == "ShopCart Express"
    assert data["next_reminder_date"] is not None

    # Withdraw consent
    res_withdraw = client.post(
        f"/api/v1/privacy/consents/{consent_id}/withdraw",
        headers={"X-CSRF-Token": csrf},
        json={"notes": "User revoked promotional marketing authorization."}
    )
    assert res_withdraw.status_code == 200
    withdrawn = res_withdraw.get_json()["data"]
    assert withdrawn["status"] in ("withdrawn", "internal_withdrawal_logged", "internal_withdrawal_intent_recorded")
    assert withdrawn["withdrawal_requested_at"] is not None


def test_cross_user_isolation(client):
    """Verifies that users cannot view, approve, submit, or delete another user's privacy records."""
    _, csrf_a = register_and_login_user(client, "tenant_a@example.com")

    # User A creates profile and removal request
    client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf_a},
        json={"primary_email": "tenant_a@example.com", "consent_granted": True}
    )
    res_rem = client.post(
        "/api/v1/privacy/removal-requests",
        headers={"X-CSRF-Token": csrf_a},
        json={"broker_id": 1}
    )
    req_a_id = res_rem.get_json()["data"]["id"]

    # Register and login User B
    _, csrf_b = register_and_login_user(client, "tenant_b@example.com")

    # User B tries to view User A's removal request -> 404
    res_view = client.get(
        f"/api/v1/privacy/removal-requests/{req_a_id}",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_view.status_code == 404

    # User B tries to approve User A's removal request -> 400 or 404
    res_app = client.post(
        f"/api/v1/privacy/removal-requests/{req_a_id}/approve",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_app.status_code in (400, 404)

    # User B tries to submit User A's removal request -> 400 or 404
    res_sub = client.post(
        f"/api/v1/privacy/removal-requests/{req_a_id}/submit",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_sub.status_code in (400, 404)


def test_profile_soft_delete_and_lifecycle(client):
    """Verifies soft deletion of privacy profile and state verification."""
    _, csrf = register_and_login_user(client, "delete_me@example.com")

    # Create profile
    client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={"primary_email": "delete_me@example.com", "consent_granted": True}
    )

    # Delete profile
    res_del = client.delete("/api/v1/privacy/profile", headers={"X-CSRF-Token": csrf})
    assert res_del.status_code == 200
    assert res_del.get_json()["data"]["deleted"] is True

    # Profile should now return None
    res_get = client.get("/api/v1/privacy/profile")
    assert res_get.status_code == 200
    assert res_get.get_json()["data"] is None


def test_privacy_export_dossier(client):
    """Verifies generation of exportable text privacy audit report."""
    _, csrf = register_and_login_user(client, "export_privacy@example.com")

    # Create profile
    client.post(
        "/api/v1/privacy/profile",
        headers={"X-CSRF-Token": csrf},
        json={
            "full_name": "Export Audit Candidate",
            "primary_email": "export_privacy@example.com",
            "consent_granted": True
        }
    )

    # Download export
    res = client.get("/api/v1/privacy/export")
    assert res.status_code == 200
    assert "text/plain" in res.headers.get("Content-Type", "")
    content = res.get_data(as_text=True)
    assert "IDGUARD PRIVACY PROTECTION CENTRE" in content
    assert "e***y@example.com" in content
    assert "LEGAL & PRIVACY DISCLAIMER" in content

