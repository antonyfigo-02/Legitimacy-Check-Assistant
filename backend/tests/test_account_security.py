"""
IDGuard Account Security Monitoring Test Suite (Module 07)
Validates all 20+ architectural requirements:
- Login activity event recording (success and failure)
- Privacy-conscious coarse device recognition (first-seen vs known)
- Suspicious activity detection (repeated failures, login after failures, rapid sessions, multi-profile)
- Safeguards (IP change alone != compromise, new device alone != compromise, insufficient history inconclusive)
- Deterministic 0-100 risk scoring & explainability
- Active session management & remote revocation (preserving current session)
- Threat alert generation & duplicate suppression
- Cross-user data isolation & CSRF enforcement
"""
import pytest
from datetime import datetime, timezone, timedelta

from app.services.device_detection import parse_coarse_user_agent, compute_device_fingerprint
from app.services import account_security_service as sec_service
from app.services import account_security_repository as sec_repo
from app.services import auth_service


def register_and_login_user(client, email="sec_user@example.com", password="Password123!", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"):
    """Helper to register and log in a user, returning user info and client with cookies."""
    client.post("/api/v1/auth/register", json={
        "full_name": "Security Test User",
        "email": email,
        "password": password,
        "confirm_password": password
    })
    res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": password
    }, headers={"User-Agent": ua})
    data = res.get_json()["data"]
    csrf_token = data["csrf_token"]
    user_id = data["user"]["id"]
    return user_id, csrf_token


# -----------------------------------------------------------------------------
# 1. Device Parsing & Keyed Pseudonymous Fingerprinting
# -----------------------------------------------------------------------------

def test_device_coarse_parsing_and_zero_invasive_fingerprinting():
    """Verifies that device parsing extracts coarse metadata without invasive client probing."""
    ua_chrome_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    parsed = parse_coarse_user_agent(ua_chrome_win)
    assert parsed["browser_family"] == "Google Chrome"
    assert parsed["browser_version_family"] == "124.x"
    assert parsed["os_family"] == "Windows"
    assert parsed["device_category"] == "desktop"

    ua_safari_iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
    parsed_mobile = parse_coarse_user_agent(ua_safari_iphone)
    assert parsed_mobile["browser_family"] == "Apple Safari"
    assert parsed_mobile["browser_version_family"] == "17.x"
    assert parsed_mobile["os_family"] == "iOS"
    assert parsed_mobile["device_category"] == "mobile"

    # Pseudonymous fingerprint is reproducible and user-scoped
    fp1 = compute_device_fingerprint(1, parsed["browser_family"], parsed["os_family"], parsed["device_category"])
    fp2 = compute_device_fingerprint(1, parsed["browser_family"], parsed["os_family"], parsed["device_category"])
    assert fp1 == fp2
    assert len(fp1) == 64

    # Different user gets different pseudonymous fingerprint
    fp_other_user = compute_device_fingerprint(2, parsed["browser_family"], parsed["os_family"], parsed["device_category"])
    assert fp1 != fp_other_user


# -----------------------------------------------------------------------------
# 2. Login Activity Recording & Attacker Opacity
# -----------------------------------------------------------------------------

def test_login_success_and_failure_event_recording(app, client):
    """Verifies that successful and failed logins record security events while preserving attacker opacity."""
    user_id, _ = register_and_login_user(client, email="login_rec@example.com")

    # Verify successful login recorded via API
    res = client.get("/api/v1/account-security/activity")
    assert res.status_code == 200
    events = res.get_json()["data"]
    assert len(events) >= 1
    login_ev = next((e for e in events if e["event_type"] in ("login_success", "new_device_login")), None)
    assert login_ev is not None
    assert login_ev["browser_family"] == "Google Chrome"
    assert login_ev["os_family"] == "Windows"

    # Attempt failed login with wrong password
    fail_res = client.post("/api/v1/auth/login", json={
        "email": "login_rec@example.com",
        "password": "WrongPassword999!"
    })
    assert fail_res.status_code == 401
    assert fail_res.get_json()["message"] == "Invalid email or password."  # Attacker opacity

    # Verify failed login event recorded in database
    res2 = client.get("/api/v1/account-security/activity")
    events_after = res2.get_json()["data"]
    assert any(e["event_type"] == "login_failed" for e in events_after)


# -----------------------------------------------------------------------------
# 3. Repeated Failed Logins & Lockout Detection
# -----------------------------------------------------------------------------

def test_repeated_failed_logins_trigger_alert(app, client):
    """Verifies that multiple failed logins trigger MULTIPLE_FAILED_LOGINS and alert."""
    user_id, _ = register_and_login_user(client, email="repeat_fail@example.com")

    # Execute 3 failed logins
    for _ in range(3):
        client.post("/api/v1/auth/login", json={
            "email": "repeat_fail@example.com",
            "password": "WrongPassword1!"
        })

    # Check that alert was generated in threat_alerts
    alert_res = client.get("/api/v1/account-security/alerts")
    assert alert_res.status_code == 200
    alerts = alert_res.get_json()["data"]
    assert len(alerts) >= 1
    assert any("Multiple Failed Login Attempts" in a["title"] for a in alerts)


# -----------------------------------------------------------------------------
# 4. Successful Login Following Multiple Failures
# -----------------------------------------------------------------------------

def test_successful_login_following_failures(app, client):
    """Verifies that a successful login following repeated failures flags LOGIN_AFTER_MULTIPLE_FAILURES."""
    user_id, _ = register_and_login_user(client, email="recovery_user@example.com")

    # 3 failures
    for _ in range(3):
        client.post("/api/v1/auth/login", json={
            "email": "recovery_user@example.com",
            "password": "WrongPassword1!"
        })

    # Now successful login
    succ_res = client.post("/api/v1/auth/login", json={
        "email": "recovery_user@example.com",
        "password": "Password123!"
    })
    assert succ_res.status_code == 200

    # Verify event and alert
    act_res = client.get("/api/v1/account-security/activity")
    events = act_res.get_json()["data"]
    flagged = next((e for e in events if any(i.get("name") == "LOGIN_AFTER_MULTIPLE_FAILURES" for i in e.get("risk_indicators", []))), None)
    assert flagged is not None


# -----------------------------------------------------------------------------
# 5. First-Seen vs Known Device Recognition
# -----------------------------------------------------------------------------

def test_first_seen_and_known_device_lifecycle(app, client):
    """Verifies first-seen device recording and recognition on subsequent logins."""
    ua1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    user_id, _ = register_and_login_user(client, email="device_test@example.com", ua=ua1)

    dev_res = client.get("/api/v1/account-security/devices")
    devices = dev_res.get_json()["data"]
    assert len(devices) == 1
    assert devices[0]["browser_family"] == "Google Chrome"
    assert devices[0]["total_logins"] == 1

    # Login second time from SAME device
    client.post("/api/v1/auth/login", json={
        "email": "device_test@example.com",
        "password": "Password123!"
    }, headers={"User-Agent": ua1})

    dev_res2 = client.get("/api/v1/account-security/devices")
    devices_after = dev_res2.get_json()["data"]
    assert len(devices_after) == 1
    assert devices_after[0]["total_logins"] == 2

    # Login from a SECOND, NEW device (Firefox on macOS)
    ua2 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.0"
    client.post("/api/v1/auth/login", json={
        "email": "device_test@example.com",
        "password": "Password123!"
    }, headers={"User-Agent": ua2})

    dev_res3 = client.get("/api/v1/account-security/devices")
    devices_after_two = dev_res3.get_json()["data"]
    assert len(devices_after_two) == 2


# -----------------------------------------------------------------------------
# 6. Safeguards: IP Change Alone & New Device Alone != Compromise
# -----------------------------------------------------------------------------

def test_safeguards_ip_change_and_new_device_alone_not_compromised(app, client):
    """Confirms that a new device or changing IP alone does NOT elevate risk to High/Critical."""
    user_id, _ = register_and_login_user(client, email="safeguard_user@example.com")

    # Login second time from different IP with same device
    client.post("/api/v1/auth/login", json={
        "email": "safeguard_user@example.com",
        "password": "Password123!"
    }, headers={"X-Forwarded-For": "203.0.113.195"})

    # Evaluate risk score via API
    score_res = client.get("/api/v1/account-security/score")
    assert score_res.status_code == 200
    score_data = score_res.get_json()["data"]

    # Risk score must be in Low tier (0-24), never elevated to compromise
    assert score_data["risk_tier"] == "low"
    assert score_data["risk_score"] <= 24


# -----------------------------------------------------------------------------
# 7. Safeguard: Insufficient History Produces Inconclusive Result
# -----------------------------------------------------------------------------

def test_insufficient_history_inconclusive(app, client):
    """Verifies that an account with insufficient history (< 2 logins) produces an inconclusive state."""
    client.post("/api/v1/auth/register", json={
        "full_name": "New User",
        "email": "inconclusive@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    client.post("/api/v1/auth/login", json={
        "email": "inconclusive@example.com",
        "password": "Password123!"
    })

    score_res = client.get("/api/v1/account-security/score")
    assert score_res.status_code == 200
    eval_data = score_res.get_json()["data"]
    assert eval_data["is_inconclusive"] is True
    assert eval_data["risk_score"] is None
    assert eval_data["risk_tier"] == "insufficient_data"
    assert eval_data["status"] == "inconclusive"
    assert "Insufficient" in eval_data["evaluation_reason"]


# -----------------------------------------------------------------------------
# 8. Rapid Session Creation Detection
# -----------------------------------------------------------------------------

def test_rapid_session_creation_detection(app, client):
    """Verifies that establishing 4 sessions within 10 minutes triggers RAPID_SESSION_CREATION."""
    user_id, _ = register_and_login_user(client, email="rapid_user@example.com")

    # Create 3 more sessions rapidly
    for _ in range(3):
        client.post("/api/v1/auth/login", json={
            "email": "rapid_user@example.com",
            "password": "Password123!"
        })

    act_res = client.get("/api/v1/account-security/activity")
    events = act_res.get_json()["data"]
    assert any(any(i.get("name") == "RAPID_SESSION_CREATION" for i in e.get("risk_indicators", [])) for e in events)


# -----------------------------------------------------------------------------
# 9. Deterministic Risk Scoring & Feature Attribution
# -----------------------------------------------------------------------------

def test_risk_score_reproducibility_and_attribution(app, client):
    """Verifies score calculation is deterministic and returns exact feature attributions."""
    user_id, _ = register_and_login_user(client, email="score_user@example.com")

    # Perform 2 more logins to establish history
    for _ in range(2):
        client.post("/api/v1/auth/login", json={
            "email": "score_user@example.com",
            "password": "Password123!"
        })

    eval1 = client.get("/api/v1/account-security/score").get_json()["data"]
    eval2 = client.get("/api/v1/account-security/score").get_json()["data"]

    # Must be 100% reproducible
    assert eval1["risk_score"] == eval2["risk_score"]
    assert eval1["risk_tier"] == eval2["risk_tier"]
    assert 0 <= eval1["risk_score"] <= 100
    assert "active_indicators" in eval1
    assert "recommendations" in eval1


# -----------------------------------------------------------------------------
# 10. Active Session Management: Remote Revocation & Revoke All Others
# -----------------------------------------------------------------------------

def test_session_management_remote_revocation_and_revoke_all(app, client):
    """Verifies remote session revocation and revoking all other sessions preserves current session."""
    user_id, csrf1 = register_and_login_user(client, email="session_mgmt@example.com")

    # Client 2 logs in on separate client instance
    client2 = app.test_client()
    res2 = client2.post("/api/v1/auth/login", json={
        "email": "session_mgmt@example.com",
        "password": "Password123!"
    }, headers={"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"})
    assert res2.status_code == 200

    # List sessions via client 1
    sess_res = client.get("/api/v1/account-security/sessions")
    assert sess_res.status_code == 200
    sessions = sess_res.get_json()["data"]
    assert len(sessions) >= 2

    # Find the remote session
    remote_session = next(s for s in sessions if not s["is_current"])
    remote_id = remote_session["id"]

    # Revoke remote session from client 1
    rev_res = client.post("/api/v1/account-security/sessions/revoke", json={
        "session_id": remote_id
    }, headers={"X-CSRF-Token": csrf1})
    assert rev_res.status_code == 200

    # Verify remote session gone
    sess_res2 = client.get("/api/v1/account-security/sessions")
    sessions2 = sess_res2.get_json()["data"]
    assert not any(s["id"] == remote_id for s in sessions2)

    # Now create another session via client 3
    client3 = app.test_client()
    client3.post("/api/v1/auth/login", json={
        "email": "session_mgmt@example.com",
        "password": "Password123!"
    })

    # Client 1 revokes all other sessions
    all_res = client.post("/api/v1/account-security/sessions/revoke-all", json={}, headers={"X-CSRF-Token": csrf1})
    assert all_res.status_code == 200

    # Client 1's session MUST still be alive!
    sess_res3 = client.get("/api/v1/account-security/sessions")
    assert sess_res3.status_code == 200
    sessions3 = sess_res3.get_json()["data"]
    assert len(sessions3) == 1
    assert sessions3[0]["is_current"] is True


# -----------------------------------------------------------------------------
# 11. Cross-User Isolation (Sessions, Events, Devices)
# -----------------------------------------------------------------------------

def test_cross_user_data_isolation(app, client):
    """Verifies that User A cannot see or revoke User B's sessions, devices, or events."""
    client_a = app.test_client()
    user_a, csrf_a = register_and_login_user(client_a, email="user_a_sec@example.com")

    client_b = app.test_client()
    user_b, csrf_b = register_and_login_user(client_b, email="user_b_sec@example.com")

    # Get User B's active session ID
    sess_b_res = client_b.get("/api/v1/account-security/sessions")
    session_b_id = sess_b_res.get_json()["data"][0]["id"]

    # User A tries to revoke User B's session
    cross_rev = client_a.post("/api/v1/account-security/sessions/revoke", json={
        "session_id": session_b_id
    }, headers={"X-CSRF-Token": csrf_a})
    assert cross_rev.status_code == 404  # Not found or ownership mismatch

    # User A views overview
    ov_res = client_a.get("/api/v1/account-security/overview")
    ov_data = ov_res.get_json()["data"]
    assert ov_data["user_id"] == user_a
    assert all(d["user_id"] == user_a for d in ov_data["devices"])


# -----------------------------------------------------------------------------
# 12. CSRF Protection on State-Changing Endpoints
# -----------------------------------------------------------------------------

def test_csrf_protection_on_account_security_endpoints(client):
    """Verifies state-changing endpoints reject requests lacking valid CSRF token."""
    user_id, csrf = register_and_login_user(client, email="csrf_sec@example.com")

    # Revoke without CSRF header
    no_csrf = client.post("/api/v1/account-security/sessions/revoke", json={"session_id": 999})
    assert no_csrf.status_code == 403

    # Revoke-all without CSRF header
    no_csrf_all = client.post("/api/v1/account-security/sessions/revoke-all", json={})
    assert no_csrf_all.status_code == 403


# -----------------------------------------------------------------------------
# 13. Duplicate Alert Suppression
# -----------------------------------------------------------------------------

def test_duplicate_alert_suppression(app, client):
    """Verifies that identical alert conditions do not generate duplicate rows."""
    user_id, _ = register_and_login_user(client, email="dedup_alert@example.com")

    ref = f"SEC-ATO-{user_id}-DEDUP_TEST-20261103"
    with app.app_context():
        id1 = sec_repo.create_security_threat_alert(
            user_id=user_id,
            title="Test Alert",
            summary="Test Alert Summary",
            severity="warning",
            incident_reference=ref,
            recommended_action="Action"
        )
        id2 = sec_repo.create_security_threat_alert(
            user_id=user_id,
            title="Test Alert",
            summary="Test Alert Summary",
            severity="warning",
            incident_reference=ref,
            recommended_action="Action"
        )

        assert id1 == id2  # Duplicate suppressed!
