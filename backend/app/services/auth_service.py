"""
IDGuard Authentication and Account Management Service
Implements Argon2id password hashing, secure session management, rate limiting,
audit logging, and profile operations with zero plaintext credential exposure.
"""
import re
import secrets
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, Tuple, List
import argon2
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from ..db import get_db

# Initialize Argon2id password hasher with secure parameters
# Type.ID = Argon2id (resistant against both GPU side-channel and tradeoff attacks)
password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # 64 MB
    parallelism=1,
    hash_len=32,
    type=argon2.Type.ID
)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 15
SESSION_LIFETIME_DAYS = 7


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """
    Validates password complexity:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one numeric digit
    - At least one special symbol
    """
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters in length."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain at least one numeric digit."
    if not re.search(r'[!@#$%^&*(),.?":{}|<>\-_=+\\/~`]', password):
        return False, "Password must contain at least one special character."
    return True, "Strong password."


def validate_email(email: str) -> bool:
    """Validates email format using standard regex."""
    if not email or len(email) > 255:
        return False
    email_regex = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'
    return bool(re.match(email_regex, email.strip()))


def hash_token(raw_token: str) -> str:
    """Computes SHA-256 hex digest for server-side token storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def record_audit_log(
    user_id: Optional[int],
    action: str,
    resource_type: str,
    resource_id: Optional[int] = None,
    ip_address: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None
):
    """Inserts an immutable audit log entry into MySQL."""
    conn = get_db()
    import json
    details_json = json.dumps(details or {}, ensure_ascii=False)
    query = """
    INSERT INTO audit_logs (user_id, action, resource_type, resource_id, ip_address, details)
    VALUES (%s, %s, %s, %s, %s, %s);
    """
    with conn.cursor() as cur:
        cur.execute(query, (user_id, action, resource_type, resource_id, ip_address, details_json))
    conn.commit()


def register_user(
    full_name: str,
    email: str,
    password: str,
    role: str = "user",
    ip_address: Optional[str] = None
) -> Dict[str, Any]:
    """
    Registers a new user with Argon2id password hashing.
    Enforces duplicate email checks and strong password rules.
    """
    name_clean = full_name.strip()
    email_clean = email.strip().lower()

    if not name_clean or len(name_clean) < 2:
        raise ValueError("Full name must be at least 2 characters.")

    if not validate_email(email_clean):
        raise ValueError("Please provide a valid email address.")

    is_strong, msg = validate_password_strength(password)
    if not is_strong:
        raise ValueError(msg)

    valid_roles = {"user", "admin", "analyst", "auditor"}
    if role not in valid_roles:
        role = "user"

    conn = get_db()
    with conn.cursor() as cur:
        # Check duplicate email
        cur.execute("SELECT id FROM users WHERE email = %s;", (email_clean,))
        if cur.fetchone():
            raise ValueError("An account with this email address already exists.")

        # Hash password with Argon2id
        hashed_pw = password_hasher.hash(password)

        insert_query = """
        INSERT INTO users (email, password_hash, full_name, role, is_active)
        VALUES (%s, %s, %s, %s, TRUE);
        """
        cur.execute(insert_query, (email_clean, hashed_pw, name_clean, role))
        user_id = cur.lastrowid

    conn.commit()

    record_audit_log(
        user_id=user_id,
        action="USER_REGISTERED",
        resource_type="user",
        resource_id=user_id,
        ip_address=ip_address,
        details={"email": email_clean, "role": role}
    )

    return {
        "id": user_id,
        "email": email_clean,
        "full_name": name_clean,
        "role": role,
        "created_at": datetime.now(timezone.utc).isoformat()
    }


def authenticate_user(
    email: str,
    password: str,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None,
    raw_device_id_cookie: Optional[str] = None
) -> Dict[str, Any]:
    """
    Authenticates a user, enforcing login rate limits, tracking failed attempts,
    and creating an opaque cryptographically random session token.
    """
    email_clean = email.strip().lower() if email else ""
    generic_error = "Invalid email or password."

    if not email_clean or not password:
        raise ValueError(generic_error)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, email, password_hash, full_name, role, is_active,
                   failed_login_attempts, locked_until, timezone
            FROM users
            WHERE email = %s;
        """, (email_clean,))
        user = cur.fetchone()

    if not user:
        record_audit_log(None, "LOGIN_FAILED", "auth", ip_address=ip_address, details={"attempted_email": email_clean})
        try:
            from .account_security_service import process_login_failure
            process_login_failure(attempted_email=email_clean, user_id=None, ip_address=ip_address, user_agent_str=user_agent_str)
        except Exception:
            pass
        raise ValueError(generic_error)

    # Check account lock status
    now_utc = datetime.now(timezone.utc)
    locked_until = user["locked_until"]
    if locked_until:
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now_utc:
            try:
                from .account_security_service import process_login_failure
                process_login_failure(
                    attempted_email=email_clean,
                    user_id=user["id"],
                    ip_address=ip_address,
                    user_agent_str=user_agent_str,
                    current_failed_attempts=user["failed_login_attempts"],
                    is_account_locked=True
                )
            except Exception:
                pass
            remaining_mins = max(1, int((locked_until - now_utc).total_seconds() / 60))
            raise ValueError(f"Account is temporarily locked due to multiple failed login attempts. Please try again in {remaining_mins} minute(s).")

    if not user["is_active"]:
        raise ValueError("This account has been deactivated. Please contact support.")

    # Verify password with Argon2id
    try:
        password_hasher.verify(user["password_hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        # Increment failed attempts and potentially lock account
        new_attempts = user["failed_login_attempts"] + 1
        with conn.cursor() as cur:
            if new_attempts >= MAX_FAILED_ATTEMPTS:
                lock_time = now_utc + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
                cur.execute("""
                    UPDATE users 
                    SET failed_login_attempts = %s, locked_until = %s
                    WHERE id = %s;
                """, (new_attempts, lock_time, user["id"]))
                record_audit_log(
                    user["id"], "ACCOUNT_LOCKED", "auth",
                    resource_id=user["id"], ip_address=ip_address,
                    details={"failed_attempts": new_attempts, "locked_minutes": LOCKOUT_DURATION_MINUTES}
                )
            else:
                cur.execute("UPDATE users SET failed_login_attempts = %s WHERE id = %s;", (new_attempts, user["id"]))
                record_audit_log(
                    user["id"], "LOGIN_FAILED", "auth",
                    resource_id=user["id"], ip_address=ip_address,
                    details={"failed_attempts": new_attempts}
                )
        conn.commit()
        try:
            from .account_security_service import process_login_failure
            process_login_failure(
                attempted_email=email_clean,
                user_id=user["id"],
                ip_address=ip_address,
                user_agent_str=user_agent_str,
                current_failed_attempts=new_attempts,
                is_account_locked=(new_attempts >= MAX_FAILED_ATTEMPTS)
            )
        except Exception:
            pass
        raise ValueError(generic_error)

    # Capture prior failed attempts before reset
    prior_failed = int(user["failed_login_attempts"] or 0)

    # Reset failed attempts and record login
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE users 
            SET failed_login_attempts = 0, locked_until = NULL, last_login_at = %s
            WHERE id = %s;
        """, (now_utc, user["id"]))
    conn.commit()

    # Process account security monitoring hook for successful login
    device_fp_hash = None
    issued_device_id = None
    try:
        from .account_security_service import process_login_success
        sec_result = process_login_success(
            user_id=user["id"],
            ip_address=ip_address,
            user_agent_str=user_agent_str,
            prior_failed_attempts=prior_failed,
            raw_device_id_cookie=raw_device_id_cookie
        )
        device_fp_hash = sec_result.get("device_fingerprint_hash")
        issued_device_id = sec_result.get("issued_device_id")
    except Exception:
        pass

    # Create opaque session token and CSRF token
    raw_session_token = secrets.token_urlsafe(32)
    raw_csrf_token = secrets.token_hex(32)
    session_hash = hash_token(raw_session_token)
    csrf_hash = hash_token(raw_csrf_token)

    # Parse basic user agent info
    device_type, browser, os_name = parse_client_device(user_agent_str)
    expires_at = now_utc + timedelta(days=SESSION_LIFETIME_DAYS)

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO user_sessions (
                user_id, session_token_hash, csrf_token_hash,
                device_type, browser, os, device_fingerprint_hash, ip_address, expires_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s);
        """, (
            user["id"], session_hash, csrf_hash,
            device_type, browser, os_name, device_fp_hash, ip_address, expires_at
        ))
        session_id = cur.lastrowid
    conn.commit()

    record_audit_log(
        user["id"], "LOGIN_SUCCESS", "session",
        resource_id=user["id"], ip_address=ip_address,
        details={"browser": browser, "os": os_name, "device": device_type}
    )
    record_audit_log(
        user["id"], "SESSION_CREATED", "session",
        resource_id=session_id, ip_address=ip_address,
        details={"session_id": session_id}
    )
    try:
        from .account_security_service import process_session_created
        process_session_created(
            user_id=user["id"],
            session_id=session_id,
            ip_address=ip_address,
            user_agent_str=user_agent_str
        )
    except Exception:
        pass

    return {
        "raw_session_token": raw_session_token,
        "raw_csrf_token": raw_csrf_token,
        "issued_device_id": issued_device_id,
        "expires_at": expires_at.isoformat(),
        "user": {
            "id": user["id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "mfa_enabled": False,
            "timezone": user.get("timezone") or "UTC"
        }
    }


def parse_client_device(user_agent_str: Optional[str]) -> Tuple[str, str, str]:
    """Lightweight heuristic parser for device type, browser, and OS."""
    if not user_agent_str:
        return "desktop", "Unknown Browser", "Unknown OS"

    ua = user_agent_str.lower()
    device = "desktop"
    if "mobi" in ua or "android" in ua or "iphone" in ua:
        device = "mobile"
    elif "tablet" in ua or "ipad" in ua:
        device = "tablet"

    browser = "Unknown Browser"
    if "edg" in ua:
        browser = "Microsoft Edge"
    elif "chrome" in ua and "safari" in ua:
        browser = "Google Chrome"
    elif "firefox" in ua:
        browser = "Mozilla Firefox"
    elif "safari" in ua and "chrome" not in ua:
        browser = "Apple Safari"

    os_name = "Unknown OS"
    if "windows" in ua:
        os_name = "Windows"
    elif "macintosh" in ua or "mac os" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    elif "android" in ua:
        os_name = "Android"
    elif "iphone" in ua or "ipad" in ua:
        os_name = "iOS"

    return device, browser, os_name


def get_user_from_session(raw_session_token: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Validates a session token hash against MySQL and returns the user object.
    Only returns active, non-expired sessions.
    If session exists but is expired, records session_expired security event.
    """
    if not raw_session_token:
        return None

    session_hash = hash_token(raw_session_token)
    now_utc = datetime.now(timezone.utc)

    conn = get_db()
    with conn.cursor() as cur:
        query = """
        SELECT s.id AS session_id, s.session_token_hash, s.csrf_token_hash,
               s.expires_at, s.device_type, s.browser, s.os, s.ip_address,
               u.id AS user_id, u.email, u.full_name, u.role, u.is_active,
               u.mfa_enabled, u.created_at, u.last_login_at, u.timezone
        FROM user_sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.session_token_hash = %s
          AND s.expires_at > %s
          AND u.is_active = TRUE;
        """
        cur.execute(query, (session_hash, now_utc))
        row = cur.fetchone()

    if not row:
        # Check if the token matches an expired session
        with conn.cursor() as cur:
            cur.execute("""
                SELECT s.id AS session_id, s.user_id, s.ip_address
                FROM user_sessions s
                WHERE s.session_token_hash = %s AND s.expires_at <= %s;
            """, (session_hash, now_utc))
            expired_row = cur.fetchone()
            if expired_row:
                try:
                    from .account_security_service import process_session_expired
                    process_session_expired(
                        user_id=expired_row["user_id"],
                        session_id=expired_row["session_id"],
                        ip_address=expired_row["ip_address"]
                    )
                except Exception:
                    pass
        return None

    # Update last_active_at periodically
    with conn.cursor() as cur:
        cur.execute("UPDATE user_sessions SET last_active_at = %s WHERE id = %s;", (now_utc, row["session_id"]))
    conn.commit()

    return {
        "session_id": row["session_id"],
        "csrf_token_hash": row["csrf_token_hash"],
        "id": row["user_id"],
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
        "mfa_enabled": bool(row["mfa_enabled"]),
        "timezone": row.get("timezone") or "UTC",
        "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else str(row["created_at"]),
        "last_login_at": row["last_login_at"].isoformat() if row["last_login_at"] and hasattr(row["last_login_at"], "isoformat") else str(row["last_login_at"]) if row["last_login_at"] else None
    }


def terminate_session(raw_session_token: str, user_id: int):
    """Logs out by deleting the current session record from MySQL."""
    if not raw_session_token:
        return
    session_hash = hash_token(raw_session_token)
    conn = get_db()
    session_id = None
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM user_sessions WHERE session_token_hash = %s AND user_id = %s;", (session_hash, user_id))
        row = cur.fetchone()
        if row:
            session_id = row["id"]
        cur.execute("DELETE FROM user_sessions WHERE session_token_hash = %s AND user_id = %s;", (session_hash, user_id))
    conn.commit()
    record_audit_log(user_id, "LOGOUT", "session", resource_id=user_id)
    try:
        from .account_security_service import process_logout
        process_logout(user_id=user_id, session_id=session_id)
    except Exception:
        pass


def revoke_session_by_id(user_id: int, session_id: int) -> bool:
    """Revokes a specific session belonging to the user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM user_sessions WHERE id = %s AND user_id = %s;", (session_id, user_id))
        deleted = cur.rowcount > 0
    conn.commit()
    if deleted:
        record_audit_log(user_id, "SESSION_REVOKED", "session", resource_id=session_id)
        try:
            from .account_security_service import process_session_revocation
            process_session_revocation(user_id=user_id, revoked_session_id=session_id, is_revoke_all=False)
        except Exception:
            pass
    return deleted


def revoke_all_sessions(user_id: int, current_session_id: Optional[int] = None) -> int:
    """Revokes all sessions for a user, optionally preserving current session."""
    conn = get_db()
    with conn.cursor() as cur:
        if current_session_id:
            cur.execute("DELETE FROM user_sessions WHERE user_id = %s AND id != %s;", (user_id, current_session_id))
        else:
            cur.execute("DELETE FROM user_sessions WHERE user_id = %s;", (user_id,))
        count = cur.rowcount
    conn.commit()
    record_audit_log(user_id, "ALL_SESSIONS_REVOKED", "session", details={"revoked_count": count})
    try:
        from .account_security_service import process_session_revocation
        process_session_revocation(user_id=user_id, is_revoke_all=True)
    except Exception:
        pass
    return count


def get_user_active_sessions(
    user_id: int,
    current_session_id: Optional[int] = None,
    mask_ips: bool = False
) -> List[Dict[str, Any]]:
    """Retrieves all active sessions for a user with optional privacy IP masking."""
    conn = get_db()
    now_utc = datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, device_type, browser, os, ip_address, location,
                   is_suspicious, created_at, last_active_at, expires_at
            FROM user_sessions
            WHERE user_id = %s AND expires_at > %s
            ORDER BY last_active_at DESC;
        """, (user_id, now_utc))
        rows = cur.fetchall()

    from .account_security_repository import mask_ip_address

    sessions = []
    for r in rows:
        raw_ip = r["ip_address"] or "127.0.0.1"
        display_ip = mask_ip_address(raw_ip) if mask_ips else raw_ip
        sessions.append({
            "id": r["id"],
            "device_type": r["device_type"],
            "browser": r["browser"] or "Web Browser",
            "os": r["os"] or "Unknown OS",
            "ip_address": display_ip,
            "raw_ip": raw_ip if not mask_ips else None,
            "location": r["location"] or "Localhost / Internal",
            "is_suspicious": bool(r["is_suspicious"]),
            "is_current": (r["id"] == current_session_id),
            "created_at": r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"]),
            "last_active_at": r["last_active_at"].isoformat() if hasattr(r["last_active_at"], "isoformat") else str(r["last_active_at"])
        })
    return sessions


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    ip_address: Optional[str] = None
):
    """
    Verifies current password and updates to new Argon2id password hash.
    Enforces password strength and updates password_changed_at.
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT password_hash FROM users WHERE id = %s;", (user_id,))
        user = cur.fetchone()

    if not user:
        raise ValueError("User not found.")

    try:
        password_hasher.verify(user["password_hash"], current_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        raise ValueError("Current password entered is incorrect.")

    is_strong, msg = validate_password_strength(new_password)
    if not is_strong:
        raise ValueError(msg)

    new_hash = password_hasher.hash(new_password)
    now_utc = datetime.now(timezone.utc)

    with conn.cursor() as cur:
        cur.execute("""
            UPDATE users 
            SET password_hash = %s, password_changed_at = %s 
            WHERE id = %s;
        """, (new_hash, now_utc, user_id))
    conn.commit()

    record_audit_log(
        user_id, "PASSWORD_CHANGED", "user",
        resource_id=user_id, ip_address=ip_address
    )
    try:
        from .account_security_service import process_password_change
        process_password_change(user_id=user_id, ip_address=ip_address, user_agent_str=None)
    except Exception:
        pass


def update_user_profile(user_id: int, full_name: str, preferences: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Updates user display name and profile preferences."""
    name_clean = full_name.strip()
    if not name_clean or len(name_clean) < 2:
        raise ValueError("Full name must be at least 2 characters.")

    import json
    pref_json = json.dumps(preferences) if preferences is not None else None

    conn = get_db()
    with conn.cursor() as cur:
        if pref_json is not None:
            cur.execute("UPDATE users SET full_name = %s, preferences = %s WHERE id = %s;", (name_clean, pref_json, user_id))
        else:
            cur.execute("UPDATE users SET full_name = %s WHERE id = %s;", (name_clean, user_id))
    conn.commit()

    record_audit_log(user_id, "PROFILE_UPDATED", "user", resource_id=user_id)
    return {"full_name": name_clean, "preferences": preferences}


def get_user_audit_logs(user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """Retrieves recent security activity history for the user."""
    conn = get_db()
    import json
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, action, resource_type, resource_id, ip_address, details, created_at
            FROM audit_logs
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT %s;
        """, (user_id, max(1, min(limit, 50))))
        rows = cur.fetchall()

    logs = []
    for r in rows:
        d = json.loads(r["details"]) if isinstance(r["details"], str) else (r["details"] or {})
        logs.append({
            "id": r["id"],
            "action": r["action"],
            "resource_type": r["resource_type"],
            "resource_id": r["resource_id"],
            "ip_address": r["ip_address"],
            "details": d,
            "created_at": r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"])
        })
    return logs

