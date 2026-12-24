"""
Unit and integration tests for IDGuard Authentication, Session Management,
Argon2id password hashing, Login Rate Limiting, CSRF Protection, and RBAC.
"""
import pytest
from app.services.auth_service import (
    validate_password_strength,
    validate_email,
    password_hasher,
    hash_token
)
from app.db import get_db_context


# -----------------------------------------------------------------------------
# 1. PASSWORD & EMAIL VALIDATION UNIT TESTS
# -----------------------------------------------------------------------------
def test_password_strength_validation():
    # Too short
    ok, msg = validate_password_strength("Short1!")
    assert not ok
    assert "at least 8 characters" in msg

    # Missing uppercase
    ok, msg = validate_password_strength("lowercase123!@#")
    assert not ok
    assert "uppercase letter" in msg

    # Missing number
    ok, msg = validate_password_strength("NoNumbersHere!@#")
    assert not ok
    assert "numeric digit" in msg

    # Missing special char
    ok, msg = validate_password_strength("NoSpecialChar123")
    assert not ok
    assert "special character" in msg

    # Valid strong password
    ok, msg = validate_password_strength("SecurityP@ssw0rd2026!")
    assert ok
    assert "Strong password" in msg


def test_email_validation():
    assert validate_email("analyst@idguard.local") is True
    assert validate_email("alex.vance+sec@company.co.uk") is True
    assert validate_email("invalid-email") is False
    assert validate_email("@domain.com") is False
    assert validate_email("") is False


# -----------------------------------------------------------------------------
# 2. REGISTRATION & ARGON2ID TESTS
# -----------------------------------------------------------------------------
def test_register_user_success(client, app):
    payload = {
        "full_name": "Test Security Officer",
        "email": "officer@idguard.local",
        "password": "Secur1ty_P@ssw0rd!",
        "confirm_password": "Secur1ty_P@ssw0rd!"
    }
    res = client.post("/api/v1/auth/register", json=payload)
    assert res.status_code == 201
    data = res.get_json()
    assert data["status"] == "success"
    assert data["data"]["email"] == "officer@idguard.local"

    # Verify Argon2id hash format in MySQL
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT password_hash FROM users WHERE email = 'officer@idguard.local';")
                row = cur.fetchone()
                assert row is not None
                # Argon2id hashes begin with $argon2id$
                assert row["password_hash"].startswith("$argon2id$")


def test_register_duplicate_email_fails(client):
    payload = {
        "full_name": "Duplicate User",
        "email": "duplicate@idguard.local",
        "password": "Secur1ty_P@ssw0rd!",
        "confirm_password": "Secur1ty_P@ssw0rd!"
    }
    res1 = client.post("/api/v1/auth/register", json=payload)
    assert res1.status_code == 201

    # Second attempt with same email
    res2 = client.post("/api/v1/auth/register", json=payload)
    assert res2.status_code == 422
    assert "already exists" in res2.get_json()["message"]


def test_register_password_mismatch(client):
    payload = {
        "full_name": "Mismatch User",
        "email": "mismatch@idguard.local",
        "password": "Secur1ty_P@ssw0rd!",
        "confirm_password": "DifferentP@ssw0rd!"
    }
    res = client.post("/api/v1/auth/register", json=payload)
    assert res.status_code == 422
    assert "do not match" in res.get_json()["message"]


# -----------------------------------------------------------------------------
# 3. LOGIN & RATE LIMITING TESTS
# -----------------------------------------------------------------------------
def test_login_success_and_cookies(client):
    # Register first
    client.post("/api/v1/auth/register", json={
        "full_name": "Login User",
        "email": "loginuser@idguard.local",
        "password": "V4lid_P@ssw0rd!",
        "confirm_password": "V4lid_P@ssw0rd!"
    })

    # Perform login
    login_res = client.post("/api/v1/auth/login", json={
        "email": "loginuser@idguard.local",
        "password": "V4lid_P@ssw0rd!"
    })
    assert login_res.status_code == 200
    body = login_res.get_json()
    assert body["status"] == "success"
    assert "csrf_token" in body["data"]

    # Verify cookies
    cookies = login_res.headers.getlist("Set-Cookie")
    has_session = any("idguard_session=" in c and "HttpOnly" in c for c in cookies)
    has_csrf = any("idguard_csrf=" in c for c in cookies)
    assert has_session, "idguard_session cookie must be HttpOnly"
    assert has_csrf, "idguard_csrf cookie must be present"


def test_login_invalid_credentials_generic_message(client):
    res = client.post("/api/v1/auth/login", json={
        "email": "nonexistent@idguard.local",
        "password": "WrongPassword123!"
    })
    assert res.status_code == 401
    assert res.get_json()["message"] == "Invalid email or password."


def test_login_rate_limiting_lockout(client):
    # Register target account
    target_email = "lockout_victim@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Victim User",
        "email": target_email,
        "password": "Target_P@ssw0rd!",
        "confirm_password": "Target_P@ssw0rd!"
    })

    # 4 failed attempts
    for _ in range(4):
        res = client.post("/api/v1/auth/login", json={"email": target_email, "password": "WrongPassword!"})
        assert res.status_code == 401
        assert "temporarily locked" not in res.get_json()["message"]

    # 5th failed attempt triggers lockout
    res5 = client.post("/api/v1/auth/login", json={"email": target_email, "password": "WrongPassword!"})
    assert res5.status_code == 401

    # 6th attempt (even with correct password!) is locked
    res6 = client.post("/api/v1/auth/login", json={"email": target_email, "password": "Target_P@ssw0rd!"})
    assert res6.status_code == 401
    assert "temporarily locked" in res6.get_json()["message"]


# -----------------------------------------------------------------------------
# 4. SESSION MANAGEMENT & LOGOUT TESTS
# -----------------------------------------------------------------------------
def test_authenticated_me_endpoint(client):
    email = "me_test@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Profile User",
        "email": email,
        "password": "MySecur3_P@ss!",
        "confirm_password": "MySecur3_P@ss!"
    })

    login_res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "MySecur3_P@ss!"
    })
    assert login_res.status_code == 200

    # Test /api/v1/auth/me
    me_res = client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    me_data = me_res.get_json()["data"]
    assert me_data["user"]["email"] == email


def test_unauthenticated_me_returns_401(client):
    res = client.get("/api/v1/auth/me")
    assert res.status_code == 401
    assert res.get_json()["error"] == "Unauthorized"


def test_logout_clears_session(client):
    email = "logout_test@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Logout User",
        "email": email,
        "password": "Logout_P@ssw0rd!",
        "confirm_password": "Logout_P@ssw0rd!"
    })

    login_res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "Logout_P@ssw0rd!"
    })
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # Logout
    logout_res = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert logout_res.status_code == 200

    # Subsequent /me request should fail with 401
    me_res = client.get("/api/v1/auth/me")
    assert me_res.status_code == 401


# -----------------------------------------------------------------------------
# 5. CSRF PROTECTION TESTS
# -----------------------------------------------------------------------------
def test_csrf_protection_rejects_missing_token(client):
    email = "csrf_test@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "CSRF User",
        "email": email,
        "password": "Csrf_P@ssw0rd123!",
        "confirm_password": "Csrf_P@ssw0rd123!"
    })
    client.post("/api/v1/auth/login", json={"email": email, "password": "Csrf_P@ssw0rd123!"})

    # Attempt state-changing PUT /api/v1/auth/profile without X-CSRF-Token header
    res = client.put("/api/v1/auth/profile", json={"full_name": "Updated Name"})
    assert res.status_code == 403
    assert "Missing required 'X-CSRF-Token' header" in res.get_json()["message"]


def test_csrf_protection_accepts_valid_token(client):
    email = "csrf_valid@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "CSRF Valid User",
        "email": email,
        "password": "Csrf_P@ssw0rd123!",
        "confirm_password": "Csrf_P@ssw0rd123!"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Csrf_P@ssw0rd123!"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # Attempt with valid CSRF header
    res = client.put(
        "/api/v1/auth/profile",
        json={"full_name": "New Valid Name"},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 200
    assert res.get_json()["data"]["full_name"] == "New Valid Name"


# -----------------------------------------------------------------------------
# 6. PHISHING SCAN OWNERSHIP & CROSS-USER ISOLATION
# -----------------------------------------------------------------------------
def test_phishing_scan_derives_authenticated_user_id(client):
    # Register & Login User A
    email_a = "user_a@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "User Alpha",
        "email": email_a,
        "password": "Alpha_P@ssw0rd1!",
        "confirm_password": "Alpha_P@ssw0rd1!"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email_a, "password": "Alpha_P@ssw0rd1!"})
    user_a_id = login_res.get_json()["data"]["user"]["id"]
    csrf_token_a = login_res.get_json()["data"]["csrf_token"]

    # Run phishing scan with spoofed user_id in client payload
    scan_res = client.post("/api/v1/phishing/scan", json={
        "input_type": "url",
        "content": "http://alpha-private-scan.xyz/login",
        "user_id": 999999  # Attempt to spoof
    }, headers={"X-CSRF-Token": csrf_token_a})
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()["data"]
    # Must be assigned to authenticated User A, not the spoofed 999999!
    assert scan_data["user_id"] == user_a_id


def test_cross_user_scan_history_isolation(client):
    # User A
    email_a = "isolate_a@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "User A",
        "email": email_a,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_a = client.post("/api/v1/auth/login", json={"email": email_a, "password": "Password123!@#"})
    csrf_a = login_a.get_json()["data"]["csrf_token"]
    scan_a = client.post("/api/v1/phishing/scan", json={
        "input_type": "url",
        "content": "http://user-a-only.xyz/login"
    }, headers={"X-CSRF-Token": csrf_a}).get_json()["data"]

    # Logout User A
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_a})

    # User B
    email_b = "isolate_b@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "User B",
        "email": email_b,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    client.post("/api/v1/auth/login", json={"email": email_b, "password": "Password123!@#"})

    # User B checks scan history -> User A's scan should NOT be visible!
    hist_res = client.get("/api/v1/phishing/history")
    b_history = hist_res.get_json()["data"]
    scan_ids = [s["scan_id"] for s in b_history]
    assert scan_a["scan_id"] not in scan_ids

    # User B attempts direct access to User A's scan dossier -> Must return 403 Forbidden!
    forbidden_res = client.get(f"/api/v1/phishing/scans/{scan_a['scan_id']}")
    assert forbidden_res.status_code == 403
    assert forbidden_res.get_json()["error"] == "Forbidden"


# -----------------------------------------------------------------------------
# 7. PART A: AUTHENTICATION SECURITY ACCEPTANCE & AUDIT TESTS
# -----------------------------------------------------------------------------
def test_cross_user_session_revocation_prevented(client, app):
    """Verifies User A cannot revoke an active session belonging to User B."""
    # Register User A
    client.post("/api/v1/auth/register", json={
        "full_name": "User Alpha",
        "email": "alpha_revoke@idguard.local",
        "password": "Alpha_P@ssw0rd1!",
        "confirm_password": "Alpha_P@ssw0rd1!"
    })
    # Register User B
    client.post("/api/v1/auth/register", json={
        "full_name": "User Beta",
        "email": "beta_revoke@idguard.local",
        "password": "Beta_P@ssw0rd1!",
        "confirm_password": "Beta_P@ssw0rd1!"
    })

    # Log in as User B to create User B's session
    login_b = client.post("/api/v1/auth/login", json={"email": "beta_revoke@idguard.local", "password": "Beta_P@ssw0rd1!"})
    user_b_sess_id = client.get("/api/v1/auth/me").get_json()["data"]["session_id"]
    csrf_b = login_b.get_json()["data"]["csrf_token"]
    
    # Log out User B
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_b})

    # Log in as User A
    login_a = client.post("/api/v1/auth/login", json={"email": "alpha_revoke@idguard.local", "password": "Alpha_P@ssw0rd1!"})
    csrf_a = login_a.get_json()["data"]["csrf_token"]

    # User A attempts to revoke User B's session ID -> must return 404 (session not found for user)
    res = client.post(
        "/api/v1/auth/sessions/revoke",
        json={"session_id": user_b_sess_id},
        headers={"X-CSRF-Token": csrf_a}
    )
    assert res.status_code == 404
    assert "not found" in res.get_json()["message"]


def test_revoke_all_sessions_preserves_current(client, app):
    """Verifies that revoke-all terminates other sessions while preserving current active session."""
    email = "multi_session@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Multi User",
        "email": email,
        "password": "Multi_P@ssw0rd1!",
        "confirm_password": "Multi_P@ssw0rd1!"
    })

    # First login (session 1)
    client.post("/api/v1/auth/login", json={"email": email, "password": "Multi_P@ssw0rd1!"})
    sess_1_id = client.get("/api/v1/auth/me").get_json()["data"]["session_id"]

    # Second login (session 2)
    login_2 = client.post("/api/v1/auth/login", json={"email": email, "password": "Multi_P@ssw0rd1!"})
    sess_2_id = client.get("/api/v1/auth/me").get_json()["data"]["session_id"]
    csrf_2 = login_2.get_json()["data"]["csrf_token"]
    assert sess_1_id != sess_2_id

    # On Session 2, revoke all other sessions
    revoke_res = client.post("/api/v1/auth/sessions/revoke-all", headers={"X-CSRF-Token": csrf_2})
    assert revoke_res.status_code == 200

    # Current session (session 2) remains valid
    me_res = client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    assert me_res.get_json()["data"]["session_id"] == sess_2_id

    # Verify session 1 is gone from database
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM user_sessions WHERE id = %s;", (sess_1_id,))
                assert cur.fetchone() is None


def test_password_change_invalidates_other_sessions(client, app):
    """Verifies that changing password revokes all other active sessions for that user."""
    email = "pw_change_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "PW Change User",
        "email": email,
        "password": "Old_P@ssw0rd1!",
        "confirm_password": "Old_P@ssw0rd1!"
    })

    # Device 1 login
    client.post("/api/v1/auth/login", json={"email": email, "password": "Old_P@ssw0rd1!"})
    dev1_sess_id = client.get("/api/v1/auth/me").get_json()["data"]["session_id"]

    # Device 2 login
    login_dev2 = client.post("/api/v1/auth/login", json={"email": email, "password": "Old_P@ssw0rd1!"})
    csrf_dev2 = login_dev2.get_json()["data"]["csrf_token"]
    dev2_sess_id = client.get("/api/v1/auth/me").get_json()["data"]["session_id"]
    assert dev1_sess_id != dev2_sess_id

    # Device 2 changes password
    pw_change_res = client.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": "Old_P@ssw0rd1!",
            "new_password": "BrandNew_P@ssw0rd2!",
            "confirm_password": "BrandNew_P@ssw0rd2!"
        },
        headers={"X-CSRF-Token": csrf_dev2}
    )
    assert pw_change_res.status_code == 200

    # Device 1 session must be deleted from database
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM user_sessions WHERE id = %s;", (dev1_sess_id,))
                assert cur.fetchone() is None
                cur.execute("SELECT id FROM user_sessions WHERE id = %s;", (dev2_sess_id,))
                assert cur.fetchone() is not None


def test_rbac_admin_required_forbidden_for_user(client, app):
    """Verifies backend RBAC: role 'user' receives 403 Forbidden on admin endpoints, while 'admin' succeeds."""
    # Register standard user
    email_user = "standard_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Standard User",
        "email": email_user,
        "password": "User_P@ssw0rd1!",
        "confirm_password": "User_P@ssw0rd1!"
    })
    client.post("/api/v1/auth/login", json={"email": email_user, "password": "User_P@ssw0rd1!"})

    # Standard user requests admin endpoint
    res = client.get("/api/v1/auth/admin/system-overview")
    assert res.status_code == 403
    assert res.get_json()["error"] == "Forbidden"

    # Promote user to 'admin' in database
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE users SET role = 'admin' WHERE email = %s;", (email_user,))
            conn.commit()

    # Re-login as promoted admin
    client.post("/api/v1/auth/login", json={"email": email_user, "password": "User_P@ssw0rd1!"})

    # Now admin request succeeds
    admin_res = client.get("/api/v1/auth/admin/system-overview")
    assert admin_res.status_code == 200
    assert admin_res.get_json()["data"]["admin_access"] is True


def test_csrf_protection_on_authenticated_phishing_scan(client):
    """Verifies CSRF header is strictly enforced for authenticated users scanning phishing content."""
    email = "csrf_phish@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "CSRF Phish User",
        "email": email,
        "password": "Phish_P@ssw0rd1!",
        "confirm_password": "Phish_P@ssw0rd1!"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Phish_P@ssw0rd1!"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # Authenticated user without CSRF header -> 403
    res_no_csrf = client.post("/api/v1/phishing/scan", json={
        "input_type": "url",
        "content": "http://csrf-attack.xyz"
    })
    assert res_no_csrf.status_code == 403
    assert res_no_csrf.get_json()["error"] == "CSRF Validation Failed"

    # Authenticated user with valid CSRF header -> 200
    res_with_csrf = client.post(
        "/api/v1/phishing/scan",
        json={"input_type": "url", "content": "http://legit-scan.com"},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_with_csrf.status_code == 200


def test_csrf_protection_on_logout(client):
    """Verifies CSRF is enforced on logout to prevent cross-site forced logout attacks."""
    email = "csrf_logout@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "CSRF Logout User",
        "email": email,
        "password": "Logout_P@ssw0rd1!",
        "confirm_password": "Logout_P@ssw0rd1!"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Logout_P@ssw0rd1!"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # Logout without CSRF header -> 403
    res_no_csrf = client.post("/api/v1/auth/logout")
    assert res_no_csrf.status_code == 403

    # Logout with valid CSRF header -> 200
    res_with_csrf = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert res_with_csrf.status_code == 200


def test_login_rate_limiting_resets_on_success(client, app):
    """Verifies failed login attempts counter resets to 0 after a successful authentication."""
    email = "rate_reset@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Reset User",
        "email": email,
        "password": "Valid_P@ssw0rd1!",
        "confirm_password": "Valid_P@ssw0rd1!"
    })

    # Fail 3 logins
    for _ in range(3):
        client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!"})

    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT failed_login_attempts FROM users WHERE email = %s;", (email,))
                assert cur.fetchone()["failed_login_attempts"] == 3

    # Successful login resets counter to 0
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Valid_P@ssw0rd1!"})
    assert login_res.status_code == 200

    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT failed_login_attempts FROM users WHERE email = %s;", (email,))
                assert cur.fetchone()["failed_login_attempts"] == 0


def test_expired_session_returns_401(client, app):
    """Verifies that an expired session token is rejected with 401 Unauthorized."""
    from datetime import datetime, timezone, timedelta
    email = "expired_sess@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Expired User",
        "email": email,
        "password": "Expired_P@ssw0rd1!",
        "confirm_password": "Expired_P@ssw0rd1!"
    })
    client.post("/api/v1/auth/login", json={"email": email, "password": "Expired_P@ssw0rd1!"})

    # Artificially expire the session in MySQL using UTC datetime
    expired_time = datetime.now(timezone.utc) - timedelta(days=1)
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE user_sessions SET expires_at = %s;", (expired_time,))
            conn.commit()

    # Calling /me should now return 401
    res = client.get("/api/v1/auth/me")
    assert res.status_code == 401
    assert res.get_json()["error"] == "Unauthorized"


def test_user_audit_logs_retrieval(client):
    """Verifies security audit logging records authentication lifecycle events."""
    email = "audit_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Audit User",
        "email": email,
        "password": "Audit_P@ssw0rd1!",
        "confirm_password": "Audit_P@ssw0rd1!"
    })
    client.post("/api/v1/auth/login", json={"email": email, "password": "Audit_P@ssw0rd1!"})

    # Fetch audit logs
    res = client.get("/api/v1/auth/audit-logs")
    assert res.status_code == 200
    logs = res.get_json()["data"]
    actions = [log["action"] for log in logs]
    assert "USER_REGISTERED" in actions
    assert "LOGIN_SUCCESS" in actions


def test_cookie_security_attributes(client):
    """Verifies that auth cookies enforce HttpOnly, SameSite, and proper Path attributes."""
    email = "cookie_sec@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Cookie User",
        "email": email,
        "password": "Cookie_P@ssw0rd1!",
        "confirm_password": "Cookie_P@ssw0rd1!"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Cookie_P@ssw0rd1!"})
    cookies = login_res.headers.getlist("Set-Cookie")

    # Find idguard_session cookie
    session_cookies = [c for c in cookies if "idguard_session=" in c]
    assert len(session_cookies) == 1
    sc = session_cookies[0]
    assert "HttpOnly" in sc
    assert "SameSite=Lax" in sc
    assert "Path=/" in sc

    # Find idguard_csrf cookie
    csrf_cookies = [c for c in cookies if "idguard_csrf=" in c]
    assert len(csrf_cookies) == 1
    cc = csrf_cookies[0]
    assert "SameSite=Lax" in cc
    assert "Path=/" in cc

