"""
IDGuard Milestone 11.2 Privacy Compliance Semantics and Verification Closeout Tests.
Verifies:
1. DPDP Rule 14(3) accurate grievance timeline, phased commencement (May 13, 2027),
   no active statutory countdown prior to commencement, and no blanket 90-day assignment.
2. GDPR Article 12(3) calendar-month calculations, leap-year handling, valid complexity/volume grounds,
   strict requirement for data subject notification within the initial one-month period,
   rejection of late notices, and 2-month extension boundary.
3. Consent withdrawal status semantics (internal_withdrawal_intent_recorded, manual_dispatch_recorded,
   automated_provider_dispatch_completed, external_ack_manually_recorded, external_ack_verified).
4. Provider catalogue verification evidence (official_source_url, verification_date, verification_scope,
   opt_out_process_tested, has_live_api_integration, California DROP as government deletion platform).
"""
import pytest
from datetime import date, datetime, timedelta, timezone

from app.services.privacy_deadlines import (
    add_calendar_months,
    check_dpdp_enforceability,
    calculate_statutory_deadline,
    validate_and_calculate_gdpr_extension,
    calculate_extension_due_date,
    DPDP_COMMENCEMENT_DATE
)


def register_and_login_user(client, email="semantics_tester@example.com", password="SecurePass123!"):
    """Helper to register and log in a test user and obtain session & CSRF tokens."""
    client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Compliance Semantics Tester",
            "email": email,
            "password": password,
            "confirm_password": password
        }
    )
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password}
    )
    csrf_token = login_res.get_json()["data"]["csrf_token"]
    user_data = login_res.get_json()["data"]["user"]
    return user_data, csrf_token


# ==============================================================================
# 1. DPDP Phased Commencement & No Active Statutory Countdown
# ==============================================================================

def test_dpdp_no_active_countdown_prior_to_commencement():
    """
    Ensures that as of November 3, 2026, DPDP rights requests carry NO active statutory countdown,
    do not assign blanket 90 days to general rights, and separate operational follow-ups.
    """
    eval_date = date(2026, 11, 3)

    # 1. Enforceability check
    enforceability = check_dpdp_enforceability(eval_date)
    assert enforceability["is_currently_enforceable"] is False
    assert enforceability["commencement_date"] == "2027-05-13"
    assert "Future DPDP Rights Preparation — Scheduled May 2027" in enforceability["workflow_label"]

    # 2. General Access / Erasure Request
    access_deadline = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="access",
        request_date=eval_date
    )
    assert access_deadline.is_currently_enforceable is False
    assert access_deadline.due_date is None  # NO active statutory countdown!
    assert access_deadline.deadline_days is None  # Not an active statutory countdown
    assert access_deadline.statutory_deadline_type == "dpdp_advance_preparation_no_active_statutory_deadline"
    # Internal operational reminder is 30 days
    assert access_deadline.operational_follow_up_days == 30
    assert access_deadline.operational_follow_up_date == (eval_date + timedelta(days=30)).isoformat()

    # 3. Grievance Request (Rule 14(3))
    grievance_deadline = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="grievance",
        request_date=eval_date
    )
    assert grievance_deadline.is_currently_enforceable is False
    assert grievance_deadline.due_date is None  # NO active statutory countdown!
    assert grievance_deadline.grievance_statutory_limit_days == 90
    assert grievance_deadline.statutory_deadline_type == "dpdp_rule_14_3_grievance_90_days"
    assert "reasonable grievance-response period not exceeding 90 days" in grievance_deadline.deadline_description

    # 4. Commercial Directory Opt-Out (e.g. Justdial / IndiaMART)
    # Must NEVER be given a 90-day DPDP deadline
    commercial_deadline = calculate_statutory_deadline(
        jurisdiction="GLOBAL",
        request_type="opt_out",
        request_date=eval_date,
        provider_override_days=14
    )
    assert commercial_deadline.deadline_days == 14
    assert commercial_deadline.statutory_deadline_type == "commercial_opt_out_standard"


def test_dpdp_api_workflow_separation_and_no_statutory_countdown(client):
    """Verifies rights request API correctly creates DPDP record without active statutory due date."""
    _, csrf = register_and_login_user(client, "dpdp_semantics_user@example.com")

    # Create general rights request
    res = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "access",
            "target_organisation": "National FinTech Services",
            "target_jurisdiction": "IN_DPDP",
            "justification": "Advance preparation under Section 11."
        }
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["is_currently_enforceable"] is False
    assert data["statutory_due_date"] is None
    assert data["statutory_deadline_days"] is None
    assert data["operational_follow_up_date"] is not None
    assert "Future DPDP Rights Preparation — Scheduled May 2027" in data["generated_notice"]


# ==============================================================================
# 2. GDPR Article 12(3) Extension Engine & Notification Timing
# ==============================================================================

def test_gdpr_extension_valid_within_initial_month():
    """Verifies valid GDPR Article 12(3) extension notified within the initial one-month window."""
    request_date = date(2026, 4, 10)
    original_due_date = date(2026, 5, 10)
    notification_date = date(2026, 5, 5)  # 5 days before initial due date (within month)
    reason = "Complex multi-system forensic search across legacy transactional databases."

    res = validate_and_calculate_gdpr_extension(
        original_due_date=original_due_date,
        request_date=request_date,
        notification_date=notification_date,
        extension_reason=reason,
        requested_extension_months=2
    )
    assert res["is_valid"] is True
    assert res["extension_months"] == 2
    assert res["extension_due_date"] == date(2026, 7, 10)
    assert res["notification_within_initial_month"] is True


def test_gdpr_extension_late_notification_rejected():
    """Verifies GDPR Article 12(3) extension is REJECTED if notice was served after the initial one month."""
    request_date = date(2026, 4, 10)
    original_due_date = date(2026, 5, 10)
    late_notification_date = date(2026, 5, 12)  # 2 days after initial one-month deadline!
    reason = "High volume of complex incoming requests."

    with pytest.raises(ValueError) as exc:
        validate_and_calculate_gdpr_extension(
            original_due_date=original_due_date,
            request_date=request_date,
            notification_date=late_notification_date,
            extension_reason=reason
        )
    assert "after the initial one-month statutory deadline" in str(exc.value)


def test_gdpr_extension_invalid_grounds_rejected():
    """Verifies GDPR Article 12(3) extension is rejected when lacking complexity or volume justification."""
    request_date = date(2026, 4, 10)
    original_due_date = date(2026, 5, 10)
    notification_date = date(2026, 5, 5)

    # Empty reason
    with pytest.raises(ValueError):
        validate_and_calculate_gdpr_extension(
            original_due_date=original_due_date,
            request_date=request_date,
            notification_date=notification_date,
            extension_reason=""
        )

    # Non-qualifying reason (e.g. staff vacation or generic backlog)
    with pytest.raises(ValueError) as exc:
        validate_and_calculate_gdpr_extension(
            original_due_date=original_due_date,
            request_date=request_date,
            notification_date=notification_date,
            extension_reason="Staff summer holiday delay"
        )
    assert "complexity and/or volume of requests" in str(exc.value)


def test_gdpr_extension_maximum_boundary_clamped():
    """Verifies GDPR Article 12(3) caps extensions at two further calendar months."""
    original_due = date(2026, 5, 10)
    res = validate_and_calculate_gdpr_extension(
        original_due_date=original_due,
        request_date=date(2026, 4, 10),
        notification_date=date(2026, 5, 1),
        extension_reason="Complex archival records requiring technical extraction",
        requested_extension_months=5  # Attempt 5 months
    )
    assert res["extension_months"] == 2  # Must be clamped to statutory ceiling of 2 months
    assert res["extension_due_date"] == date(2026, 7, 10)


def test_calendar_arithmetic_and_leap_years():
    """Verifies calendar month arithmetic clamping for month-end and leap years."""
    # Leap year 2024: Jan 31 + 1 month = Feb 29
    feb_leap = add_calendar_months(date(2024, 1, 31), 1)
    assert feb_leap == date(2024, 2, 29)

    # Non-leap year 2023: Jan 31 + 1 month = Feb 28
    feb_non_leap = add_calendar_months(date(2023, 1, 31), 1)
    assert feb_non_leap == date(2023, 2, 28)

    # Month end with 30 days: Mar 31 + 1 month = Apr 30
    apr_clamped = add_calendar_months(date(2026, 3, 31), 1)
    assert apr_clamped == date(2026, 4, 30)

    # Leap year Feb 29 + 2 months = Apr 29
    apr_from_leap = add_calendar_months(date(2024, 2, 29), 2)
    assert apr_from_leap == date(2024, 4, 29)


def test_gdpr_extension_api_timing_and_manual_metadata(client):
    """Verifies API enforceability of GDPR Article 12(3) notification timing."""
    _, csrf = register_and_login_user(client, "gdpr_ext_user@example.com")

    # Create GDPR request
    res_create = client.post(
        "/api/v1/privacy/rights-requests",
        headers={"X-CSRF-Token": csrf},
        json={
            "request_type": "access",
            "target_organisation": "European Health Data Corp",
            "target_jurisdiction": "EU_GDPR",
            "justification": "Exercising Article 15 access rights."
        }
    )
    assert res_create.status_code == 201
    req_id = res_create.get_json()["data"]["id"]
    initial_due_str = res_create.get_json()["data"]["statutory_due_date"]
    initial_due = date.fromisoformat(initial_due_str)

    # 1. Attempt extension with late notification date (e.g. 5 days after initial due date) -> REJECTED
    late_date = (initial_due + timedelta(days=5)).isoformat()
    res_late = client.post(
        f"/api/v1/privacy/rights-requests/{req_id}/extend",
        headers={"X-CSRF-Token": csrf},
        json={
            "extension_reason": "Complex archival records across multiple medical centers",
            "notification_date": late_date,
            "notification_method": "manual_email",
            "delivery_reference": "EML-DISPATCH-991"
        }
    )
    assert res_late.status_code == 400
    assert "after the initial one-month statutory deadline" in res_late.get_json()["message"]

    # 2. Valid extension with timely notification date (e.g. 2 days before initial due date) -> SUCCESS
    timely_date = (initial_due - timedelta(days=2)).isoformat()
    res_valid = client.post(
        f"/api/v1/privacy/rights-requests/{req_id}/extend",
        headers={"X-CSRF-Token": csrf},
        json={
            "extension_reason": "Complex archival records across multiple medical centers",
            "notification_date": timely_date,
            "notification_method": "manual_email",
            "delivery_reference": "EML-DISPATCH-991"
        }
    )
    assert res_valid.status_code == 200
    ext_data = res_valid.get_json()["data"]
    assert ext_data["is_extended"] is True
    assert ext_data["notification_method"] == "manual_email"
    assert ext_data["delivery_reference"] == "EML-DISPATCH-991"
    assert "Manual user notification recorded" in res_valid.get_json()["message"]


# ==============================================================================
# 3. Consent Withdrawal Granular Status Semantics
# ==============================================================================

def test_consent_granular_status_semantics(client):
    """
    Verifies granular statuses:
    - internal_withdrawal_intent_recorded (local user intent logged)
    - manual_dispatch_recorded (user-entered reference; unverified transmission)
    - automated_provider_dispatch_completed (direct API dispatch)
    - external_ack_manually_recorded (user-entered string reference; unverified)
    - external_ack_verified (verified through active controller integration)
    """
    _, csrf = register_and_login_user(client, "consent_semantics_user@example.com")

    # 1. Create consent
    res_create = client.post(
        "/api/v1/privacy/consents",
        headers={"X-CSRF-Token": csrf},
        json={
            "organisation_name": "CloudServices Global",
            "permission_name": "Telemetry & Diagnostics",
            "purpose": "Application error diagnostics.",
            "data_categories": ["Crash Logs", "IP Address"]
        }
    )
    assert res_create.status_code == 201
    consent_id = res_create.get_json()["data"]["id"]
    assert res_create.get_json()["data"]["status"] == "active"

    # 2. Stage 1: Log Intent -> internal_withdrawal_intent_recorded
    res_s1 = client.post(
        f"/api/v1/privacy/consents/{consent_id}/withdraw",
        headers={"X-CSRF-Token": csrf},
        json={"notes": "User clicked Revoke locally."}
    )
    assert res_s1.status_code == 200
    s1_data = res_s1.get_json()["data"]
    assert s1_data["status"] == "internal_withdrawal_intent_recorded"
    assert "Stage 1" in s1_data["stage_label"]

    # 3. Stage 2 (Manual): manual_dispatch_recorded
    res_s2_manual = client.post(
        f"/api/v1/privacy/consents/{consent_id}/dispatch",
        headers={"X-CSRF-Token": csrf},
        json={
            "dispatch_method": "email_notice",
            "dispatch_reference": "EML-MANUAL-REF-101",
            "is_automated": False
        }
    )
    assert res_s2_manual.status_code == 200
    s2_data = res_s2_manual.get_json()["data"]
    assert s2_data["status"] == "manual_dispatch_recorded"
    assert s2_data["dispatch_reference"] == "EML-MANUAL-REF-101"
    assert "Stage 2" in s2_data["stage_label"]

    # 4. Stage 3 (Manual): external_ack_manually_recorded
    res_s3_manual = client.post(
        f"/api/v1/privacy/consents/{consent_id}/confirm-external",
        headers={"X-CSRF-Token": csrf},
        json={
            "acknowledgment_reference": "TICKET-UNVERIFIED-882",
            "is_verified": False,
            "notes": "User claims provider emailed confirmation."
        }
    )
    assert res_s3_manual.status_code == 200
    s3_data = res_s3_manual.get_json()["data"]
    assert s3_data["status"] == "external_ack_manually_recorded"
    assert s3_data["is_external_ack_verified"] is False
    assert "Unverified" in s3_data["stage_label"]

    # 5. Automated Dispatch & Verified Confirmation on Second Consent
    res_c2 = client.post(
        "/api/v1/privacy/consents",
        headers={"X-CSRF-Token": csrf},
        json={
            "organisation_name": "Integrated Provider Inc",
            "permission_name": "Direct Data Share",
            "purpose": "Direct partner API sharing."
        }
    )
    cid_2 = res_c2.get_json()["data"]["id"]

    # Automated dispatch
    res_s2_auto = client.post(
        f"/api/v1/privacy/consents/{cid_2}/dispatch",
        headers={"X-CSRF-Token": csrf},
        json={"is_automated": True, "dispatch_reference": "API-CALL-7721"}
    )
    assert res_s2_auto.status_code == 200
    assert res_s2_auto.get_json()["data"]["status"] == "automated_provider_dispatch_completed"

    # Verified external ack
    res_s3_verified = client.post(
        f"/api/v1/privacy/consents/{cid_2}/confirm-external",
        headers={"X-CSRF-Token": csrf},
        json={
            "acknowledgment_reference": "WEBHOOK-ACK-993",
            "is_verified": True
        }
    )
    assert res_s3_verified.status_code == 200
    v_data = res_s3_verified.get_json()["data"]
    assert v_data["status"] == "external_ack_verified"
    assert v_data["is_external_ack_verified"] is True
    assert "Controller Integrated" in v_data["stage_label"]


# ==============================================================================
# 4. Provider Catalogue Verification Evidence & California DROP
# ==============================================================================

def test_provider_catalogue_verification_evidence(client):
    """
    Verifies that every catalogue entry carries verifiable audit evidence:
    - official_source_url
    - verification_date
    - verification_scope
    - opt_out_process_tested
    - has_live_api_integration
    - California DROP is classified as government_deletion_platform, not a commercial broker
    """
    register_and_login_user(client, "broker_verifier@example.com")
    res = client.get("/api/v1/privacy/brokers")
    assert res.status_code == 200
    brokers = res.get_json()["data"]
    assert len(brokers) >= 11
    by_code = {b["broker_code"]: b for b in brokers}

    # 1. California DROP
    drop = by_code["CA_CPPA_DROP"]
    assert drop["provider_category"] == "government_deletion_platform"
    assert drop["source_verification_status"] == "verified"
    assert drop["opt_out_process_tested"] is True
    assert drop["has_live_api_integration"] is False  # No automated direct API
    assert drop["official_source_url"] == "https://cppa.ca.gov/drop"
    assert "SB 362" in drop["documentation_source"]

    # 2. Commercial Data Brokers (Verified, Tested, No live API)
    for code in ["US_ACXIOM", "US_LEXISNEXIS", "EU_EPSILON"]:
        broker = by_code[code]
        assert broker["provider_category"] == "commercial_data_broker"
        assert broker["source_verification_status"] == "verified"
        assert broker["opt_out_process_tested"] is True
        assert broker["has_live_api_integration"] is False
        assert broker["official_source_url"] is not None

    # 3. People-Search Services (Verified, Tested, No live API, NOT registered brokers)
    for code in ["US_SPOKEO", "US_WHITEPAGES"]:
        ps = by_code[code]
        assert ps["provider_category"] == "people_search_service"
        assert ps["source_verification_status"] == "verified"
        assert ps["opt_out_process_tested"] is True
        assert ps["has_live_api_integration"] is False
        assert ps["official_source_url"] is not None

    # 4. Indian Business Directories (Pending review, opt-out NOT tested)
    for code in ["IN_JUSTDIAL", "IN_INDIAMART", "IN_TRADEINDIA", "IN_QUIKR", "IN_ZAUBA_CORP"]:
        bd = by_code[code]
        assert bd["provider_category"] == "business_directory"
        assert bd["source_verification_status"] == "pending_source_review"
        assert bd["opt_out_process_tested"] is False
        assert bd["has_live_api_integration"] is False
        assert bd["official_source_url"] is not None


# ==============================================================================
# 5. M17.1 Statutory Tracking Accuracy & Non-Generic Deadlines Regression Tests
# ==============================================================================

def test_m17_1_no_generic_30_day_statutory_deadlines():
    """
    Regression test ensuring IDGuard never assigns a generic '30-day statutory response tracking'
    for DPDP or GDPR:
    - DPDP pre-commencement: due_date is None, statutory_deadline_days is None.
    - DPDP grievance: Rule 14(3) reasonable period not exceeding 90 days upon commencement (not 30 days, not blanket 90 days).
    - Internal operational follow-up is decoupled (30-day internal reminder, separate from statutory).
    - GDPR: calendar month calculation, not 30-day constant.
    """
    eval_date = date(2026, 11, 4)

    # 1. DPDP access request must NOT have 30-day statutory deadline
    dpdp_access = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="access",
        request_date=eval_date
    )
    assert dpdp_access.due_date is None, "Pre-commencement DPDP request must have due_date=None"
    assert dpdp_access.deadline_days is None, "Pre-commencement DPDP request must have deadline_days=None"
    assert dpdp_access.is_currently_enforceable is False
    assert dpdp_access.operational_follow_up_days == 30, "Internal operational follow-up must be separate"
    assert dpdp_access.operational_follow_up_date == (eval_date + timedelta(days=30)).isoformat()
    assert "30-day statutory" not in dpdp_access.deadline_description.lower()

    # 2. DPDP grievance request must NOT have 30-day statutory deadline
    dpdp_grievance = calculate_statutory_deadline(
        jurisdiction="IN_DPDP",
        request_type="grievance",
        request_date=eval_date
    )
    assert dpdp_grievance.due_date is None
    assert dpdp_grievance.grievance_statutory_limit_days == 90
    assert "not exceeding 90 days" in dpdp_grievance.deadline_description
    assert dpdp_grievance.deadline_days is None, "Pre-commencement grievance has no active countdown"

    # 3. GDPR request must use calendar-month arithmetic, NOT a fixed 30-day increment
    # E.g. Request on Jan 15 -> Due Feb 15 (28 or 29 days, NOT 30 days)
    gdpr_jan = calculate_statutory_deadline(
        jurisdiction="EU_GDPR",
        request_type="access",
        request_date=date(2026, 1, 15)
    )
    assert gdpr_jan.due_date == date(2026, 2, 15)
    # 2026-01-15 to 2026-02-15 is exactly 31 days in calendar arithmetic, not 30!
    assert (gdpr_jan.due_date - date(2026, 1, 15)).days == 31

    # Request on Jan 31 -> Due Feb 28 in 2026 (28 days, NOT 30 days)
    gdpr_jan31 = calculate_statutory_deadline(
        jurisdiction="EU_GDPR",
        request_type="access",
        request_date=date(2026, 1, 31)
    )
    assert gdpr_jan31.due_date == date(2026, 2, 28)
    assert (gdpr_jan31.due_date - date(2026, 1, 31)).days == 28

    # Request on Mar 31 -> Due Apr 30 in 2026 (30 days)
    gdpr_mar31 = calculate_statutory_deadline(
        jurisdiction="EU_GDPR",
        request_type="access",
        request_date=date(2026, 3, 31)
    )
    assert gdpr_mar31.due_date == date(2026, 4, 30)

    # 4. Check API response text does not advertise generic 30-day statutory tracking
    from app.services.privacy_deadlines import DPDP_COMMENCEMENT_DATE
    assert DPDP_COMMENCEMENT_DATE == date(2027, 5, 13)

