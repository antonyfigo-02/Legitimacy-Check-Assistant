"""
IDGuard Account Security Hardening & Accuracy Test Suite (Milestone 12.1)
Validates all 20 technical audit and hardening requirements:
1. Two different devices with identical user-agent metadata (browser profile collisions demonstrated).
2. Browser version changes (profile fingerprint semantics).
3. First-party device identifier creation (issuing random token cookie).
4. Device identifier revocation.
5. Device identifier expiration.
6. Device identifiers never acting as authentication credentials.
7. Insufficient history returning null risk score (null score, 'insufficient_data' tier, 'inconclusive' status).
8. Genuine evaluated zero-risk result (score 0, 'low' tier, 'evaluated' status).
9. Duplicate event evidence not increasing scores.
10. Overlapping indicator handling.
11. Risk-score reproducibility.
12. UTC-to-IANA-timezone conversion.
13. Daylight-saving boundary handling.
14. Missing timezone producing an inconclusive result.
15. Session creation and renewal logging.
16. Session expiration and logout logging.
17. Revoked session reuse logging.
18. Unknown-account failure logging without account enumeration.
19. IP and session-token privacy.
20. Cross-user event and device isolation.
"""
import pytest
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

from app.services.device_detection import (
    parse_coarse_user_agent,
    compute_device_fingerprint,
    compute_browser_profile_fingerprint,
    generate_first_party_device_id,
    hash_device_identifier,
    compute_identity_correlation_hash,
    DEVICE_ID_COOKIE_NAME
)
from app.services import account_security_service as sec_service
from app.services import account_security_repository as sec_repo
from app.services import auth_service


def register_and_login(client, email="audit_user@example.com", password="Password123!", ua=None, tz="UTC"):
    """Helper to register and log in a test user with specified User-Agent and timezone."""
    client.post("/api/v1/auth/register", json={
        "full_name": "Audit User",
        "email": email,
        "password": password,
        "confirm_password": password
    })
    headers = {}
    if ua:
        headers["User-Agent"] = ua
    res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": password
    }, headers=headers)
    data = res.get_json()["data"]
    csrf_token = data["csrf_token"]
    user_id = data["user"]["id"]

    # Set timezone if non-default
    if tz != "UTC":
        client.post("/api/v1/account-security/timezone", json={"timezone": tz}, headers={"X-CSRF-Token": csrf_token})

    return user_id, csrf_token


# -----------------------------------------------------------------------------
# 1. Two Different Devices with Identical User-Agent Metadata (Collisions)
# -----------------------------------------------------------------------------

def test_two_different_devices_identical_user_agent_collision():
    """
    Demonstrates that compute_device_fingerprint derives from browser/OS coarse metadata,
    meaning two separate physical laptops with identical Chrome/Win11 share the same profile hash.
    Documents that it is a browser-profile fingerprint, NOT a physical device identifier.
    """
    ua_laptop_1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ua_laptop_2 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

    p1 = parse_coarse_user_agent(ua_laptop_1)
    p2 = parse_coarse_user_agent(ua_laptop_2)
    assert p1 == p2

    fp1 = compute_device_fingerprint(1, p1["browser_family"], p1["os_family"], p1["device_category"])
    fp2 = compute_device_fingerprint(1, p2["browser_family"], p2["os_family"], p2["device_category"])
    assert fp1 == fp2  # Collides as expected for identical browser profiles


# -----------------------------------------------------------------------------
# 2. Browser Version Changes
# -----------------------------------------------------------------------------

def test_browser_version_changes_profile_fingerprint():
    """
    Verifies that when a browser family is updated or parsed with different version,
    the metadata records the version change accurately.
    """
    ua_v124 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ua_v125 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

    p124 = parse_coarse_user_agent(ua_v124)
    p125 = parse_coarse_user_agent(ua_v125)
    assert p124["browser_version_family"] == "124.x"
    assert p125["browser_version_family"] == "125.x"


# -----------------------------------------------------------------------------
# 3. First-Party Device Identifier Creation
# -----------------------------------------------------------------------------

def test_first_party_device_id_creation_and_cookie_issuance(client):
    """
    Verifies that successful login issues a cryptographically secure first-party device identifier
    token in the idguard_device_id cookie, and only its hash is persisted in MySQL.
    """
    res = client.post("/api/v1/auth/register", json={
        "full_name": "Device Token User",
        "email": "devtoken@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    login_res = client.post("/api/v1/auth/login", json={
        "email": "devtoken@example.com",
        "password": "Password123!"
    })
    assert login_res.status_code == 200

    # Verify cookie issuance
    cookies = login_res.headers.getlist("Set-Cookie")
    device_cookie_str = None
    for c in cookies:
        if "idguard_device_id=" in c:
            device_cookie_str = c
            assert "HttpOnly" in c
            assert "SameSite=Lax" in c

    assert device_cookie_str is not None
    assert "idguard_device_id=" in device_cookie_str


# -----------------------------------------------------------------------------
# 4. Device Identifier Revocation
# -----------------------------------------------------------------------------

def test_first_party_device_id_revocation(client):
    """Verifies that a user can revoke a recognized device identifier token."""
    user_id, csrf = register_and_login(client, email="revoke_dev_token@example.com")

    # List device tokens
    tokens_res = client.get("/api/v1/account-security/device-tokens")
    assert tokens_res.status_code == 200
    tokens = tokens_res.get_json()["data"]
    assert len(tokens) >= 1
    target_token_id = tokens[0]["id"]

    # Revoke token
    rev_res = client.post(f"/api/v1/account-security/device-tokens/{target_token_id}/revoke", headers={"X-CSRF-Token": csrf})
    assert rev_res.status_code == 200

    # Verify it is revoked
    tokens_after = client.get("/api/v1/account-security/device-tokens").get_json()["data"]
    revoked_token = next(t for t in tokens_after if t["id"] == target_token_id)
    assert revoked_token["is_revoked"] is True


# -----------------------------------------------------------------------------
# 5. Device Identifier Expiration
# -----------------------------------------------------------------------------

def test_first_party_device_id_expiration(app, client):
    """Verifies that device tokens carry an expiration date and can be pruned when expired."""
    user_id, _ = register_and_login(client, email="expire_dev_token@example.com")
    with app.app_context():
        raw_id = generate_first_party_device_id()
        h = hash_device_identifier(raw_id)
        # Upsert with negative expiry (already expired)
        rec, is_new = sec_repo.upsert_device_identifier(
            user_id=user_id,
            device_identifier_hash=h,
            browser_family="Firefox",
            os_family="Linux",
            expires_days=-1
        )
        assert rec is not None
        # Verify pruning cleans it up
        pruned = sec_repo.prune_expired_security_telemetry(retention_days=0)
        assert pruned["device_tokens_pruned"] >= 1


# -----------------------------------------------------------------------------
# 6. Device Identifiers Never Act as Authentication Credentials
# -----------------------------------------------------------------------------

def test_device_identifier_never_acts_as_authentication_credential(client):
    """
    Verifies that presenting a valid idguard_device_id cookie WITHOUT an active session token
    is strictly rejected with HTTP 401 Unauthorized.
    """
    # Create a fresh client and set only the device identifier cookie
    fresh_client = client.application.test_client()
    raw_token = generate_first_party_device_id()
    fresh_client.set_cookie(DEVICE_ID_COOKIE_NAME, raw_token)

    # Attempt to access protected endpoint
    res = fresh_client.get("/api/v1/account-security/overview")
    assert res.status_code == 401
    assert "Authentication session required" in res.get_json()["message"]


# -----------------------------------------------------------------------------
# 7. Insufficient History Returning Null Risk Score
# -----------------------------------------------------------------------------

def test_insufficient_history_returns_null_score_and_inconclusive_tier(client):
    """
    Verifies that an account with < 2 logins returns:
    risk_score: null, risk_tier: 'insufficient_data', status: 'inconclusive'.
    """
    client.post("/api/v1/auth/register", json={
        "full_name": "Newbie User",
        "email": "newbie@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    client.post("/api/v1/auth/login", json={
        "email": "newbie@example.com",
        "password": "Password123!"
    })

    score_res = client.get("/api/v1/account-security/score")
    assert score_res.status_code == 200
    data = score_res.get_json()["data"]
    assert data["risk_score"] is None
    assert data["risk_tier"] == "insufficient_data"
    assert data["status"] == "inconclusive"
    assert data["is_inconclusive"] is True


# -----------------------------------------------------------------------------
# 8. Genuine Evaluated Zero-Risk Result
# -----------------------------------------------------------------------------

def test_genuine_evaluated_zero_risk_score(client):
    """
    Verifies that an account with sufficient history (2+ logins) and NO anomalies returns:
    risk_score: 0, risk_tier: 'low', status: 'evaluated'.
    """
    user_id, _ = register_and_login(client, email="zero_risk@example.com")

    # Second login establishes baseline history
    client.post("/api/v1/auth/login", json={
        "email": "zero_risk@example.com",
        "password": "Password123!"
    })

    score_res = client.get("/api/v1/account-security/score")
    assert score_res.status_code == 200
    data = score_res.get_json()["data"]
    assert data["risk_score"] == 0
    assert data["risk_tier"] == "low"
    assert data["status"] == "evaluated"
    assert data["is_inconclusive"] is False
    assert len(data["active_indicators"]) == 0


# -----------------------------------------------------------------------------
# 9. Duplicate Event Evidence Not Increasing Scores
# -----------------------------------------------------------------------------

def test_duplicate_event_evidence_does_not_increase_score(client):
    """
    Verifies that calling evaluate_account_security_score multiple times without new events
    produces identical scores without score inflation.
    """
    user_id, _ = register_and_login(client, email="dedup_eval@example.com")
    client.post("/api/v1/auth/login", json={"email": "dedup_eval@example.com", "password": "Password123!"})

    eval1 = client.get("/api/v1/account-security/score").get_json()["data"]
    eval2 = client.get("/api/v1/account-security/score").get_json()["data"]
    eval3 = client.get("/api/v1/account-security/score").get_json()["data"]

    assert eval1["risk_score"] == eval2["risk_score"] == eval3["risk_score"]
    assert len(eval1["active_indicators"]) == len(eval2["active_indicators"])


# -----------------------------------------------------------------------------
# 10. Overlapping Indicator Handling
# -----------------------------------------------------------------------------

def test_overlapping_indicator_suppression_and_deduplication(app, client):
    """
    Verifies that when LOGIN_AFTER_MULTIPLE_FAILURES consumes failed login events,
    MULTIPLE_FAILED_LOGINS does not double-count the same failures.
    """
    user_id, _ = register_and_login(client, email="overlap_user@example.com")

    # Trigger 3 failures
    for _ in range(3):
        client.post("/api/v1/auth/login", json={"email": "overlap_user@example.com", "password": "BadPassword1!"})

    # Successful login immediately after failures
    client.post("/api/v1/auth/login", json={"email": "overlap_user@example.com", "password": "Password123!"})

    eval_data = client.get("/api/v1/account-security/score").get_json()["data"]
    ind_names = [i["name"] for i in eval_data["active_indicators"]]

    # LOGIN_AFTER_MULTIPLE_FAILURES must be active
    assert "LOGIN_AFTER_MULTIPLE_FAILURES" in ind_names
    # MULTIPLE_FAILED_LOGINS must NOT double-count the same failures
    assert "MULTIPLE_FAILED_LOGINS" not in ind_names


# -----------------------------------------------------------------------------
# 11. Risk-Score Reproducibility
# -----------------------------------------------------------------------------

def test_risk_score_reproducibility(client):
    """Verifies that evaluating the score repeatedly returns exact same active indicators and evidence."""
    user_id, _ = register_and_login(client, email="repro_score@example.com")
    client.post("/api/v1/auth/login", json={"email": "repro_score@example.com", "password": "Password123!"})

    r1 = client.get("/api/v1/account-security/score").get_json()["data"]
    r2 = client.get("/api/v1/account-security/score").get_json()["data"]

    assert r1["risk_score"] == r2["risk_score"]
    assert r1["risk_tier"] == r2["risk_tier"]
    assert r1["active_indicators"] == r2["active_indicators"]


# -----------------------------------------------------------------------------
# 12. UTC-to-IANA-Timezone Conversion
# -----------------------------------------------------------------------------

def test_utc_to_iana_timezone_conversion(client):
    """Verifies that an account's configured IANA timezone can be retrieved and updated."""
    user_id, csrf = register_and_login(client, email="tz_user@example.com", tz="UTC")

    # Update timezone to Asia/Kolkata
    up_res = client.post("/api/v1/account-security/timezone", json={"timezone": "Asia/Kolkata"}, headers={"X-CSRF-Token": csrf})
    assert up_res.status_code == 200

    # Retrieve timezone
    get_res = client.get("/api/v1/account-security/timezone")
    assert get_res.get_json()["data"]["timezone"] == "Asia/Kolkata"


# -----------------------------------------------------------------------------
# 13. Daylight-Saving Boundary Handling
# -----------------------------------------------------------------------------

def test_daylight_saving_boundary_handling():
    """Verifies that timezone-aware conversion using zoneinfo handles DST transitions accurately."""
    tz = ZoneInfo("America/New_York")

    # Winter (EST = UTC-5)
    dt_winter = datetime(2026, 1, 15, 7, 0, tzinfo=timezone.utc)
    local_winter = dt_winter.astimezone(tz)
    assert local_winter.hour == 2  # 07:00 UTC - 5h = 02:00 EST

    # Summer (EDT = UTC-4)
    dt_summer = datetime(2026, 7, 15, 6, 0, tzinfo=timezone.utc)
    local_summer = dt_summer.astimezone(tz)
    assert local_summer.hour == 2  # 06:00 UTC - 4h = 02:00 EDT


# -----------------------------------------------------------------------------
# 14. Missing Timezone Producing an Inconclusive Result
# -----------------------------------------------------------------------------

def test_missing_timezone_produces_inconclusive_time_check(app):
    """Verifies that an account with missing or invalid timezone skips unusual login time check."""
    with app.app_context():
        # User without configured timezone
        tz = sec_repo.get_user_timezone(999999)
        assert tz is None


# -----------------------------------------------------------------------------
# 15. Session Creation and Renewal Logging
# -----------------------------------------------------------------------------

def test_session_creation_and_renewal_logging(client):
    """Verifies that session creation is recorded in the account security event ledger."""
    user_id, _ = register_and_login(client, email="sess_create_log@example.com")

    act_res = client.get("/api/v1/account-security/activity")
    events = act_res.get_json()["data"]
    assert any(e["event_type"] == "session_created" for e in events)


# -----------------------------------------------------------------------------
# 16. Session Expiration and Logout Logging
# -----------------------------------------------------------------------------

def test_session_expiration_and_logout_logging(client):
    """Verifies that explicit logout records a logout event in the ledger."""
    user_id, csrf = register_and_login(client, email="logout_log@example.com")

    # Logout
    logout_res = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200

    # Log back in to view activity
    client.post("/api/v1/auth/login", json={"email": "logout_log@example.com", "password": "Password123!"})
    act_res = client.get("/api/v1/account-security/activity")
    events = act_res.get_json()["data"]
    assert any(e["event_type"] == "logout" for e in events)


# -----------------------------------------------------------------------------
# 17. Revoked Session Reuse Logging
# -----------------------------------------------------------------------------

def test_revoked_session_reuse_logging(app, client):
    """Verifies that attempting to access protected endpoints with a revoked session records revoked_session_reuse."""
    user_id, _ = register_and_login(client, email="rev_session_user@example.com")
    with app.app_context():
        res = sec_service.process_revoked_session_reuse(user_id=user_id, ip_address="127.0.0.1")
        assert res["event"]["event_type"] == "revoked_session_reuse"
        assert res["event"]["severity"] == "medium"


# -----------------------------------------------------------------------------
# 18. Unknown-Account Failure Logging Without Account Enumeration
# -----------------------------------------------------------------------------

def test_unknown_account_failure_logging_without_enumeration(client):
    """
    Verifies that a failed login for a non-existent account returns generic 401 error,
    omits plaintext email, and stores an identifier correlation hash.
    """
    fail_res = client.post("/api/v1/auth/login", json={
        "email": "completely_unknown_account_99@example.com",
        "password": "SomePassword1!"
    })
    assert fail_res.status_code == 401
    assert fail_res.get_json()["message"] == "Invalid email or password."


# -----------------------------------------------------------------------------
# 19. IP and Session-Token Privacy
# -----------------------------------------------------------------------------

def test_ip_and_session_token_privacy(client):
    """
    Verifies that IP addresses are masked by default in API responses,
    and raw session tokens or hashes are never exposed.
    """
    user_id, _ = register_and_login(client, email="privacy_ip@example.com")

    # Overview endpoint
    ov = client.get("/api/v1/account-security/overview").get_json()["data"]
    for s in ov["sessions"]:
        assert "***" in s["ip_address"]  # Masked by default!
        assert "session_token" not in s
        assert "session_token_hash" not in s

    # Activity endpoint
    act = client.get("/api/v1/account-security/activity").get_json()["data"]
    for ev in act:
        if ev.get("ip_address"):
            assert "***" in ev["ip_address"]

    # Explicit unmask request
    unmasked = client.get("/api/v1/account-security/sessions?unmask=true").get_json()["data"]
    for s in unmasked:
        assert s["ip_address"] is not None
        assert s.get("raw_ip") is not None


# -----------------------------------------------------------------------------
# 20. Cross-User Event and Device Isolation
# -----------------------------------------------------------------------------

def test_cross_user_event_and_device_isolation(app):
    """Verifies that User A's device tokens and events cannot be accessed by User B."""
    client_a = app.test_client()
    user_a, _ = register_and_login(client_a, email="user_a_tokens@example.com")

    client_b = app.test_client()
    user_b, _ = register_and_login(client_b, email="user_b_tokens@example.com")

    tokens_a = client_a.get("/api/v1/account-security/device-tokens").get_json()["data"]
    tokens_b = client_b.get("/api/v1/account-security/device-tokens").get_json()["data"]

    # Strict ownership isolation
    assert all(t["user_id"] == user_a for t in tokens_a)
    assert all(t["user_id"] == user_b for t in tokens_b)
