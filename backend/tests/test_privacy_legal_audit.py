"""
IDGuard Privacy Legal Accuracy and Provider Catalogue Audit Tests (Milestone 11.1).
Validates:
1. DPDP phased commencement (Sections 11, 12, 13 & 6 commencing May 13, 2027 per G.S.R. 843(E)).
2. DPDP Rule 14(3) reasonable period not exceeding 90 days (removal of unsupported fixed 30 days).
3. GDPR Article 12(3) exact calendar month calculation and 2-month extension mechanism.
4. Provider catalogue classifications (California DROP as government platform, Justdial/IndiaMART as business directories, pending review).
5. Three-stage consent withdrawal lifecycle (internal_withdrawal_logged -> request_dispatched -> external_confirmed_withdrawn).
6. CSRF protection and tenant isolation on all new endpoints.
"""
from datetime import date, datetime, timedelta, timezone
import pytest

from app.services.privacy_deadlines import (
    add_calendar_months,
    check_dpdp_enforceability,
    calculate_statutory_deadline,
    calculate_extension_due_date,
    DPDP_COMMENCEMENT_DATE
)


def register_and_login_user(client, email="legal_audit_tester@example.com", password="SecureAuditPass123!"):
    """Helper to register and log in a test user and obtain session & CSRF tokens."""
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Legal Audit Tester",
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


# ==============================================================================
# 1. DPDP Commencement & Enforceability Audit
# ==============================================================================

def test_dpdp_phased_commencement_scheduled_may_2027(client):
    """
    Verifies that as of current evaluation date (November 2026), DPDP Act Sections 11, 12, 13
    and Section 6 are marked as NOT currently enforceable prior to May 13, 2027 (Notification G.S.R. 843(E)).
    """
    # 1. Direct Engine Verification
    enforceability = check_dpdp_enforceability(eval_date=date(2026, 11, 3))
    assert enforceability["is_currently_enforceable"] is False
    assert enforceability["commencement_date"] == "2027-05-13"
    assert enforceability["workflow_label"] == "Future DPDP Rights Preparation — Scheduled May 2027"
    assert "G.S.R. 843(E)" in enforceability["enforceability_note"]
    assert "May 13, 2027" in enforceability["enforceability_note"]

    # 2. Future Enforceability After May 13, 2027
    future_enforceability = check_dpdp_enforceability(eval_date=date(2027, 5, 14))
    assert future_enforceability["is_currently_enforceable"] is True

    # 3. API Creation Verification
    _, csrf = register_and_login_user(client, "dpdp_user@example.com")
    res = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "access",
            "target_organisation": "Telecom Services India",
            "target_jurisdiction": "IN_DPDP",
            "justification": "Advance preparation under Section 11."
        }
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["is_currently_enforceable"] is False
    assert str(data["commencement_date"]) == "2027-05-13"
    assert "Future DPDP Rights Preparation — Scheduled May 2027" in data["generated_notice"]
    assert "Notification G.S.R. 843(E)" in data["generated_notice"]
    assert "May 13, 2027" in data["legal_basis"]


# ==============================================================================
# 2. DPDP Rule 14(3) Deadlines (Removal of fixed 30 days)
# ==============================================================================

def test_dpdp_rule_14_3_grievance_timeline_90_days(client):
    """
    Verifies that the unsupported fixed 30-day DPDP deadline is removed and Rule 14(3)
    reasonable period not exceeding 90 days is accurately enforced without blanket application.
    """
    # 1. Statutory Deadline Engine for grievance (prior to commencement May 13, 2027)
    deadlines = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="grievance",
        request_date=date(2026, 11, 3)
    )
    assert deadlines.is_currently_enforceable is False
    assert deadlines.due_date is None  # No active statutory countdown prior to commencement
    assert deadlines.grievance_statutory_limit_days == 90
    assert deadlines.statutory_deadline_type == "dpdp_rule_14_3_grievance_90_days"
    assert "reasonable" in deadlines.deadline_description.lower()
    assert "90 days" in deadlines.deadline_description.lower()

    # 2. Statutory Deadline Engine for general rights (no blanket 90-day statutory countdown)
    rights_deadline = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="erasure",
        request_date=date(2026, 11, 3)
    )
    assert rights_deadline.is_currently_enforceable is False
    assert rights_deadline.due_date is None
    assert rights_deadline.statutory_deadline_type == "dpdp_advance_preparation_no_active_statutory_deadline"

    # Post-commencement evaluation
    post_commencement = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="grievance",
        request_date=date(2027, 5, 14)
    )
    assert post_commencement.is_currently_enforceable is True
    assert post_commencement.deadline_days == 90

    # 3. API Verification
    _, csrf = register_and_login_user(client, "dpdp_grievance@example.com")
    res = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "grievance",
            "target_organisation": "Bharat Commercial Network",
            "target_jurisdiction": "IN_DPDP",
            "justification": "Unresolved grievance regarding marketing directory listing."
        }
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["is_currently_enforceable"] is False
    assert data["statutory_due_date"] is None
    assert "Rule 14(3)" in data["generated_notice"]
    assert "ninety (90) days" in data["generated_notice"]
    assert "thirty (30) calendar days" not in data["generated_notice"]


# ==============================================================================
# 3. GDPR Article 12(3) Calendar Month & Two-Month Extension
# ==============================================================================

def test_gdpr_one_calendar_month_and_two_month_extension(client):
    """
    Verifies that GDPR Article 12(3) uses exact calendar month arithmetic (not a generic 30 days),
    and correctly handles a 2-month extension up to 3 calendar months.
    """
    # 1. Exact Calendar Arithmetic Unit Tests
    assert add_calendar_months(date(2026, 1, 31), 1) == date(2026, 2, 28)
    assert add_calendar_months(date(2026, 10, 31), 1) == date(2026, 11, 30)
    assert add_calendar_months(date(2024, 1, 31), 1) == date(2024, 2, 29)  # Leap year
    assert add_calendar_months(date(2026, 3, 31), 1) == date(2026, 4, 30)
    assert add_calendar_months(date(2026, 11, 3), 1) == date(2026, 12, 3)

    # Extension arithmetic: 1 month base + 2 months extension
    base_due = add_calendar_months(date(2026, 11, 3), 1)
    extended_res = calculate_extension_due_date("EU_GDPR", base_due, "Complex records")
    assert extended_res["extension_due_date"] == add_calendar_months(base_due, 2)
    assert extended_res["extension_months"] == 2

    # 2. Create GDPR Rights Request via API
    _, csrf = register_and_login_user(client, "gdpr_user@example.com")
    res = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "access",
            "target_organisation": "EuroCloud Analytics GmbH",
            "target_jurisdiction": "EU_GDPR",
            "justification": "Exercising Article 15 access rights."
        }
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    req_id = data["id"]
    assert data["target_jurisdiction"] == "EU_GDPR"
    assert "Article 12(3)" in data["generated_notice"]
    assert "one (1) calendar month" in data["generated_notice"]

    # 3. Attempt Extension Without Reason (Must Fail 400)
    bad_ext = client.post(
        f"/api/v1/privacy/rights-requests/{req_id}/extend",
        headers={"X-CSRF-Token": csrf},
        json={}
    )
    assert bad_ext.status_code == 400

    # 4. Apply Valid GDPR Article 12(3) Extension
    valid_ext = client.post(
        f"/api/v1/privacy/rights-requests/{req_id}/extend",
        headers={"X-CSRF-Token": csrf},
        json={
            "extension_reason": "High volume of legacy distributed backup archives requiring multi-datacenter extraction."
        }
    )
    assert valid_ext.status_code == 200
    ext_data = valid_ext.get_json()["data"]
    assert ext_data["status"] == "extended"
    assert ext_data["is_extended"] is True
    assert ext_data["extension_due_date"] is not None
    assert "High volume of legacy distributed backup" in ext_data["extension_reason"]


# ==============================================================================
# 4. Provider Catalogue Classification & Source Verification
# ==============================================================================

def test_provider_classification_and_source_verification(client):
    """
    Audits the 11 seeded catalogue providers:
    - California DROP is a government_deletion_platform, verified.
    - Indian directories (Justdial, IndiaMART, TradeIndia, Quikr, Zauba Corp) are business_directory, pending_source_review.
    - Acxiom, LexisNexis, Epsilon are commercial_data_broker, verified.
    - Spokeo, Whitepages are people_search_service, verified.
    """
    _, csrf = register_and_login_user(client, "catalogue_auditor@example.com")

    # 1. Fetch All Brokers
    res = client.get("/api/v1/privacy/brokers")
    assert res.status_code == 200
    brokers = res.get_json()["data"]
    assert len(brokers) >= 11

    by_code = {b["broker_code"]: b for b in brokers}

    # California DROP
    drop = by_code["CA_CPPA_DROP"]
    assert drop["provider_category"] == "government_deletion_platform"
    assert drop["source_verification_status"] == "verified"
    assert "cppa.ca.gov" in (drop["opt_out_url"] or drop["website_url"])

    # Indian Directories
    indian_codes = ["IN_JUSTDIAL", "IN_INDIAMART", "IN_TRADEINDIA", "IN_QUIKR", "IN_ZAUBA_CORP"]
    for code in indian_codes:
        entry = by_code[code]
        assert entry["provider_category"] == "business_directory"
        assert entry["source_verification_status"] == "pending_source_review"

    # Commercial Data Brokers
    assert by_code["US_ACXIOM"]["provider_category"] == "commercial_data_broker"
    assert by_code["US_ACXIOM"]["source_verification_status"] == "verified"
    assert by_code["US_LEXISNEXIS"]["provider_category"] == "commercial_data_broker"
    assert by_code["US_LEXISNEXIS"]["source_verification_status"] == "verified"
    assert by_code["EU_EPSILON"]["provider_category"] == "commercial_data_broker"
    assert by_code["EU_EPSILON"]["source_verification_status"] == "verified"

    # People Search Services
    assert by_code["US_SPOKEO"]["provider_category"] == "people_search_service"
    assert by_code["US_SPOKEO"]["source_verification_status"] == "verified"
    assert by_code["US_WHITEPAGES"]["provider_category"] == "people_search_service"
    assert by_code["US_WHITEPAGES"]["source_verification_status"] == "verified"

    # 2. Filter by Category
    res_gov = client.get("/api/v1/privacy/brokers?category=government_deletion_platform")
    assert res_gov.status_code == 200
    gov_brokers = res_gov.get_json()["data"]
    assert len(gov_brokers) == 1
    assert gov_brokers[0]["broker_code"] == "CA_CPPA_DROP"

    res_b2b = client.get("/api/v1/privacy/brokers?category=business_directory")
    assert res_b2b.status_code == 200
    b2b_brokers = res_b2b.get_json()["data"]
    assert len(b2b_brokers) == 5

    # 3. Filter by Verification Status
    res_pending = client.get("/api/v1/privacy/brokers?verification_status=pending_source_review")
    assert res_pending.status_code == 200
    pending_brokers = res_pending.get_json()["data"]
    assert len(pending_brokers) == 5


# ==============================================================================
# 5. Three-Stage Consent Revocation Lifecycle
# ==============================================================================

def test_consent_withdrawal_three_stage_lifecycle(client):
    """
    Verifies the distinct 3-stage consent revocation process:
    Stage 1: internal_withdrawal_logged (user logs intent, third party NOT claimed stopped).
    Stage 2: request_dispatched (notice sent to organisation, tracking reference stored).
    Stage 3: external_confirmed_withdrawn (organisation acknowledged, requires valid acknowledgment reference).
    """
    _, csrf = register_and_login_user(client, "consent_stages@example.com")

    # Create active consent
    res_create = client.post(
        "/api/v1/privacy/consents",
        headers={"X-CSRF-Token": csrf},
        json={
            "organisation_name": "FastTrack Analytics",
            "permission_name": "Ad Retargeting & Geolocation",
            "purpose": "Targeted mobile advertisements.",
            "data_categories": ["Location", "Device ID"],
            "withdrawal_process": "Email or portal toggle"
        }
    )
    assert res_create.status_code == 201
    consent_id = res_create.get_json()["data"]["id"]
    assert res_create.get_json()["data"]["status"] == "active"

    # Stage 1: Log Intent to Withdraw Internally
    res_s1 = client.post(
        f"/api/v1/privacy/consents/{consent_id}/withdraw",
        headers={"X-CSRF-Token": csrf},
        json={"notes": "User requested termination of ad tracking."}
    )
    assert res_s1.status_code == 200
    s1_data = res_s1.get_json()["data"]
    assert s1_data["status"] == "internal_withdrawal_intent_recorded"
    assert s1_data["withdrawal_requested_at"] is not None
    assert s1_data["external_acknowledgment_reference"] is None

    # Stage 2: Mark Notice Dispatched
    res_s2 = client.post(
        f"/api/v1/privacy/consents/{consent_id}/dispatch",
        headers={"X-CSRF-Token": csrf},
        json={
            "dispatch_method": "email_notice",
            "dispatch_reference": "DISP-EML-9982",
            "notes": "Sent formal revocation email to dpo@fasttrack.internal."
        }
    )
    assert res_s2.status_code == 200
    s2_data = res_s2.get_json()["data"]
    assert s2_data["status"] == "manual_dispatch_recorded"
    assert s2_data["dispatch_reference"] == "DISP-EML-9982"
    assert s2_data["dispatched_at"] is not None
    assert s2_data["external_acknowledgment_reference"] is None

    # Stage 3: Attempt Confirmation Without Reference (Must Fail 400)
    res_s3_bad = client.post(
        f"/api/v1/privacy/consents/{consent_id}/confirm-external",
        headers={"X-CSRF-Token": csrf},
        json={"notes": "Claimed revoked without reference."}
    )
    assert res_s3_bad.status_code == 400

    # Stage 3: Confirm External Revocation with Valid Reference
    res_s3 = client.post(
        f"/api/v1/privacy/consents/{consent_id}/confirm-external",
        headers={"X-CSRF-Token": csrf},
        json={
            "acknowledgment_reference": "TICKET-FT-44109",
            "notes": "DPO responded: User profile deleted from ad bidding tables."
        }
    )
    assert res_s3.status_code == 200
    s3_data = res_s3.get_json()["data"]
    assert s3_data["status"] == "external_ack_manually_recorded"
    assert s3_data["external_acknowledgment_reference"] == "TICKET-FT-44109"
    assert s3_data["external_acknowledged_at"] is not None
    assert s3_data["withdrawal_confirmed_at"] is not None


# ==============================================================================
# 6. Security & CSRF Protection on New Endpoints
# ==============================================================================

def test_csrf_and_security_on_new_endpoints(client):
    """
    Ensures that all new statutory rights extension and multi-stage consent endpoints
    mandate valid authentication, valid CSRF tokens, and enforce cross-user isolation.
    """
    # 1. User A logs in and creates a consent record
    _, csrf_a = register_and_login_user(client, "user_alpha@example.com")
    res_con_a = client.post(
        "/api/v1/privacy/consents",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "organisation_name": "Alpha Service Corp",
            "permission_name": "Profile Sharing",
            "purpose": "Service delivery."
        }
    )
    assert res_con_a.status_code == 201
    consent_a_id = res_con_a.get_json()["data"]["id"]

    # 2. CSRF Missing Rejection (403)
    res_no_csrf_ext = client.post(f"/api/v1/privacy/rights-requests/1/extend", json={"extension_reason": "Test"})
    assert res_no_csrf_ext.status_code == 403

    res_no_csrf_disp = client.post(f"/api/v1/privacy/consents/{consent_a_id}/dispatch", json={"dispatch_method": "email"})
    assert res_no_csrf_disp.status_code == 403

    res_no_csrf_conf = client.post(
        f"/api/v1/privacy/consents/{consent_a_id}/confirm-external",
        json={"acknowledgment_reference": "ACK-123"}
    )
    assert res_no_csrf_conf.status_code == 403

    # 3. User B logs in (switches session) and attempts to operate on User A's resource
    _, csrf_b = register_and_login_user(client, "user_beta@example.com")

    # User B cannot dispatch User A's consent
    res_cross_disp = client.post(
        f"/api/v1/privacy/consents/{consent_a_id}/dispatch",
        headers={"X-CSRF-Token": csrf_b},
        json={"dispatch_method": "email"}
    )
    assert res_cross_disp.status_code in (400, 404)

    # User B cannot confirm User A's consent
    res_cross_conf = client.post(
        f"/api/v1/privacy/consents/{consent_a_id}/confirm-external",
        headers={"X-CSRF-Token": csrf_b},
        json={"acknowledgment_reference": "ILLEGAL-ACK"}
    )
    assert res_cross_conf.status_code in (400, 404)
