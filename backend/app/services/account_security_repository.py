"""
IDGuard Account Security Monitoring Repository
Provides MySQL database persistence and retrieval for:
- User known devices (privacy-preserving coarse profiles)
- Account security event ledger (login, failure, revocation, password events)
- Rule-based risk score evaluations
- Threat alerts integration and deduplication
"""
import json
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple

from ..db import get_db
from .device_detection import compute_identity_correlation_hash


def _format_datetime(dt: Optional[datetime]) -> Optional[str]:
    """Helper to convert datetime objects to ISO-8601 strings."""
    if not dt:
        return None
    if hasattr(dt, "isoformat"):
        return dt.isoformat()
    return str(dt)


def mask_ip_address(ip_str: Optional[str]) -> Optional[str]:
    """
    Masks IPv4 and IPv6 addresses for privacy-preserving display.
    Example: 192.168.1.100 -> 192.168.***.***, 2001:db8:85a3:: -> 2001:db8:****:****
    """
    if not ip_str:
        return None
    ip = ip_str.strip()
    if ":" in ip:
        parts = ip.split(":")
        if len(parts) >= 2:
            return f"{parts[0]}:{parts[1]}:****:****"
        return "2001:db8:****:****"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.***"
    return "127.0.***.***"


# -----------------------------------------------------------------------------
# 1. User Known Devices
# -----------------------------------------------------------------------------

def get_known_device(user_id: int, device_fingerprint_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieves an existing device record by user and pseudonymous fingerprint."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, user_id, device_fingerprint_hash, browser_family,
                   browser_version_family, os_family, device_category,
                   first_seen_at, last_seen_at, is_trusted, total_logins, created_at
            FROM user_known_devices
            WHERE user_id = %s AND device_fingerprint_hash = %s;
        """, (user_id, device_fingerprint_hash))
        row = cur.fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "device_fingerprint_hash": row["device_fingerprint_hash"],
        "browser_family": row["browser_family"],
        "browser_version_family": row["browser_version_family"],
        "os_family": row["os_family"],
        "device_category": row["device_category"],
        "first_seen_at": _format_datetime(row["first_seen_at"]),
        "last_seen_at": _format_datetime(row["last_seen_at"]),
        "is_trusted": bool(row["is_trusted"]),
        "total_logins": int(row["total_logins"]),
        "created_at": _format_datetime(row["created_at"])
    }


def upsert_known_device(
    user_id: int,
    device_fingerprint_hash: str,
    browser_family: str,
    browser_version_family: Optional[str],
    os_family: str,
    device_category: str
) -> Tuple[Dict[str, Any], bool]:
    """
    Upserts a known device record.
    Returns (device_dict, is_new: bool).
    If device already exists, updates last_seen_at and increments total_logins.
    """
    conn = get_db()
    now_utc = datetime.now(timezone.utc)
    existing = get_known_device(user_id, device_fingerprint_hash)

    with conn.cursor() as cur:
        if existing:
            cur.execute("""
                UPDATE user_known_devices
                SET last_seen_at = %s,
                    total_logins = total_logins + 1,
                    browser_version_family = COALESCE(%s, browser_version_family)
                WHERE id = %s;
            """, (now_utc, browser_version_family, existing["id"]))
            conn.commit()
            updated = get_known_device(user_id, device_fingerprint_hash)
            return updated or existing, False
        else:
            # Check how many known devices user already has before inserting this one.
            # An account's very first device serves as the initial baseline device, not an anomalous new device.
            cur.execute("SELECT COUNT(*) as cnt FROM user_known_devices WHERE user_id = %s;", (user_id,))
            cnt_row = cur.fetchone()
            prior_device_count = cnt_row["cnt"] if cnt_row else 0
            is_new_anomalous_device = bool(prior_device_count > 0)

            cur.execute("""
                INSERT INTO user_known_devices (
                    user_id, device_fingerprint_hash, browser_family,
                    browser_version_family, os_family, device_category,
                    first_seen_at, last_seen_at, is_trusted, total_logins
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, 1);
            """, (
                user_id, device_fingerprint_hash, browser_family,
                browser_version_family, os_family, device_category,
                now_utc, now_utc
            ))
            conn.commit()
            new_device = get_known_device(user_id, device_fingerprint_hash)
            return new_device or {}, is_new_anomalous_device


def list_user_devices(user_id: int) -> List[Dict[str, Any]]:
    """Retrieves all recognized devices for a specific user, ordered by recency."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, user_id, device_fingerprint_hash, browser_family,
                   browser_version_family, os_family, device_category,
                   first_seen_at, last_seen_at, is_trusted, total_logins, created_at
            FROM user_known_devices
            WHERE user_id = %s
            ORDER BY last_seen_at DESC;
        """, (user_id,))
        rows = cur.fetchall()

    return [{
        "id": r["id"],
        "user_id": r["user_id"],
        "device_fingerprint_hash": r["device_fingerprint_hash"],
        "browser_family": r["browser_family"],
        "browser_version_family": r["browser_version_family"],
        "os_family": r["os_family"],
        "device_category": r["device_category"],
        "first_seen_at": _format_datetime(r["first_seen_at"]),
        "last_seen_at": _format_datetime(r["last_seen_at"]),
        "is_trusted": bool(r["is_trusted"]),
        "total_logins": int(r["total_logins"]),
        "created_at": _format_datetime(r["created_at"])
    } for r in rows]


# -----------------------------------------------------------------------------
# 1B. User Device Identifiers (First-Party Cryptographically Random Tokens)
# -----------------------------------------------------------------------------

def get_device_identifier(user_id: int, device_identifier_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieves an existing first-party device identifier record by user and hash."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, user_id, device_identifier_hash, browser_family,
                   os_family, device_category, first_seen_at, last_seen_at,
                   expires_at, revoked_at, is_revoked, created_at
            FROM user_device_identifiers
            WHERE user_id = %s AND device_identifier_hash = %s;
        """, (user_id, device_identifier_hash))
        row = cur.fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "device_identifier_hash": row["device_identifier_hash"],
        "browser_family": row["browser_family"],
        "os_family": row["os_family"],
        "device_category": row["device_category"],
        "first_seen_at": _format_datetime(row["first_seen_at"]),
        "last_seen_at": _format_datetime(row["last_seen_at"]),
        "expires_at": _format_datetime(row["expires_at"]),
        "revoked_at": _format_datetime(row["revoked_at"]),
        "is_revoked": bool(row["is_revoked"]),
        "created_at": _format_datetime(row["created_at"])
    }


def upsert_device_identifier(
    user_id: int,
    device_identifier_hash: str,
    browser_family: Optional[str] = None,
    os_family: Optional[str] = None,
    device_category: str = "desktop",
    expires_days: int = 90
) -> Tuple[Dict[str, Any], bool]:
    """
    Upserts or refreshes a cryptographically random first-party device identifier token.
    Returns (device_dict, is_new: bool).
    """
    conn = get_db()
    now_utc = datetime.now(timezone.utc)
    expires_at = now_utc + timedelta(days=expires_days)
    existing = get_device_identifier(user_id, device_identifier_hash)

    with conn.cursor() as cur:
        if existing:
            # If revoked, it cannot be refreshed
            if existing["is_revoked"]:
                return existing, False
            cur.execute("""
                UPDATE user_device_identifiers
                SET last_seen_at = %s,
                    expires_at = %s,
                    browser_family = COALESCE(%s, browser_family),
                    os_family = COALESCE(%s, os_family)
                WHERE id = %s;
            """, (now_utc, expires_at, browser_family, os_family, existing["id"]))
            conn.commit()
            updated = get_device_identifier(user_id, device_identifier_hash)
            return updated or existing, False
        else:
            cur.execute("""
                INSERT INTO user_device_identifiers (
                    user_id, device_identifier_hash, browser_family,
                    os_family, device_category, first_seen_at, last_seen_at,
                    expires_at, is_revoked
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, FALSE);
            """, (
                user_id, device_identifier_hash, browser_family,
                os_family, device_category, now_utc, now_utc, expires_at
            ))
            conn.commit()
            new_dev = get_device_identifier(user_id, device_identifier_hash)
            return new_dev or {}, True


def revoke_device_identifier(user_id: int, device_identifier_id: int) -> bool:
    """Revokes a recognized first-party device identifier for an authenticated user."""
    conn = get_db()
    now_utc = datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE user_device_identifiers
            SET is_revoked = TRUE, revoked_at = %s
            WHERE id = %s AND user_id = %s;
        """, (now_utc, device_identifier_id, user_id))
        updated = cur.rowcount > 0
        conn.commit()
    return updated


def list_user_device_identifiers(user_id: int) -> List[Dict[str, Any]]:
    """Retrieves all recognized device identifier tokens for a user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, user_id, device_identifier_hash, browser_family,
                   os_family, device_category, first_seen_at, last_seen_at,
                   expires_at, revoked_at, is_revoked, created_at
            FROM user_device_identifiers
            WHERE user_id = %s
            ORDER BY last_seen_at DESC;
        """, (user_id,))
        rows = cur.fetchall()

    return [{
        "id": r["id"],
        "user_id": r["user_id"],
        "device_identifier_hash": r["device_identifier_hash"],
        "browser_family": r["browser_family"],
        "os_family": r["os_family"],
        "device_category": r["device_category"],
        "first_seen_at": _format_datetime(r["first_seen_at"]),
        "last_seen_at": _format_datetime(r["last_seen_at"]),
        "expires_at": _format_datetime(r["expires_at"]),
        "revoked_at": _format_datetime(r["revoked_at"]),
        "is_revoked": bool(r["is_revoked"]),
        "created_at": _format_datetime(r["created_at"])
    } for r in rows]


# -----------------------------------------------------------------------------
# 2. Account Security Events
# -----------------------------------------------------------------------------

def generate_event_id() -> str:
    """Generates a unique security event reference code (e.g. ASE-20261103-A1B2C3)."""
    date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    rnd = secrets.token_hex(4).upper()
    return f"ASE-{date_str}-{rnd}"


def record_security_event(
    user_id: Optional[int],
    event_type: str,
    severity: str = "low",
    attempted_email: Optional[str] = None,
    device_category: Optional[str] = None,
    browser_family: Optional[str] = None,
    os_family: Optional[str] = None,
    ip_address: Optional[str] = None,
    device_fingerprint_hash: Optional[str] = None,
    identifier_hash: Optional[str] = None,
    is_new_device: bool = False,
    risk_indicators: Optional[List[Dict[str, Any]]] = None,
    event_status: str = "normal",
    source_module: str = "account_security",
    details: Optional[Dict[str, Any]] = None,
    event_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Records an account security event in MySQL.
    For unknown accounts (user_id is None):
    - Computes identifier_hash via HMAC-SHA256 of attempted_email to enable correlation
    - Prevents account enumeration by omitting plaintext attempted_email from database storage
    """
    conn = get_db()
    ev_id = event_id or generate_event_id()
    indicators_json = json.dumps(risk_indicators or [], ensure_ascii=False)
    details_json = json.dumps(details or {}, ensure_ascii=False)
    now_utc = datetime.now(timezone.utc)

    # Privacy safeguard: for unknown accounts, derive correlation hash and suppress raw email
    eff_ident_hash = identifier_hash
    stored_attempted_email = None
    if user_id is None and attempted_email:
        eff_ident_hash = eff_ident_hash or compute_identity_correlation_hash(attempted_email)
        stored_attempted_email = None  # Do not store raw email for unknown accounts
    elif user_id is not None:
        stored_attempted_email = attempted_email

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, attempted_email, event_type, severity,
                device_category, browser_family, os_family, ip_address,
                device_fingerprint_hash, identifier_hash, is_new_device,
                risk_indicators, event_status, source_module, details, created_at
            ) VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s,
                %s, %s, %s, %s, %s
            );
        """, (
            ev_id, user_id, stored_attempted_email, event_type, severity,
            device_category, browser_family, os_family, ip_address,
            device_fingerprint_hash, eff_ident_hash, is_new_device,
            indicators_json, event_status, source_module, details_json, now_utc
        ))
        conn.commit()

    return {
        "event_id": ev_id,
        "user_id": user_id,
        "event_type": event_type,
        "severity": severity,
        "device_category": device_category,
        "browser_family": browser_family,
        "os_family": os_family,
        "ip_address": ip_address,
        "is_new_device": is_new_device,
        "risk_indicators": risk_indicators or [],
        "event_status": event_status,
        "source_module": source_module,
        "details": details or {},
        "created_at": _format_datetime(now_utc)
    }


def list_user_security_events(
    user_id: int,
    limit: int = 50,
    event_type: Optional[str] = None,
    mask_ips: bool = True
) -> List[Dict[str, Any]]:
    """Retrieves security activity events for an authenticated user with privacy-masked IPs."""
    conn = get_db()
    query = """
        SELECT id, event_id, user_id, attempted_email, event_type, severity,
                device_category, browser_family, os_family, ip_address,
                device_fingerprint_hash, is_new_device, risk_indicators,
                event_status, source_module, details, created_at
        FROM account_security_events
        WHERE user_id = %s
    """
    params: List[Any] = [user_id]
    if event_type:
        query += " AND event_type = %s"
        params.append(event_type)

    query += " ORDER BY created_at DESC LIMIT %s;"
    params.append(max(1, min(limit, 100)))

    with conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = cur.fetchall()

    events = []
    for r in rows:
        inds = json.loads(r["risk_indicators"]) if isinstance(r["risk_indicators"], str) else (r["risk_indicators"] or [])
        dets = json.loads(r["details"]) if isinstance(r["details"], str) else (r["details"] or {})
        raw_ip = r["ip_address"]
        display_ip = mask_ip_address(raw_ip) if (mask_ips and raw_ip) else raw_ip

        events.append({
            "id": r["id"],
            "event_id": r["event_id"],
            "user_id": r["user_id"],
            "event_type": r["event_type"],
            "severity": r["severity"],
            "device_category": r["device_category"],
            "browser_family": r["browser_family"],
            "os_family": r["os_family"],
            "ip_address": display_ip,
            "raw_ip": raw_ip if not mask_ips else None,
            "is_new_device": bool(r["is_new_device"]),
            "risk_indicators": inds,
            "event_status": r["event_status"],
            "source_module": r["source_module"],
            "details": dets,
            "created_at": _format_datetime(r["created_at"])
        })
    return events


def get_recent_user_events(user_id: int, since_utc: datetime) -> List[Dict[str, Any]]:
    """Retrieves all user events since a specified UTC timestamp."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, event_id, user_id, event_type, severity,
                   device_category, browser_family, os_family, ip_address,
                   device_fingerprint_hash, is_new_device, risk_indicators,
                   event_status, source_module, details, created_at
            FROM account_security_events
            WHERE user_id = %s AND created_at >= %s
            ORDER BY created_at DESC;
        """, (user_id, since_utc))
        rows = cur.fetchall()

    events = []
    for r in rows:
        inds = json.loads(r["risk_indicators"]) if isinstance(r["risk_indicators"], str) else (r["risk_indicators"] or [])
        dets = json.loads(r["details"]) if isinstance(r["details"], str) else (r["details"] or {})
        events.append({
            "id": r["id"],
            "event_id": r["event_id"],
            "user_id": r["user_id"],
            "event_type": r["event_type"],
            "severity": r["severity"],
            "device_category": r["device_category"],
            "browser_family": r["browser_family"],
            "os_family": r["os_family"],
            "ip_address": r["ip_address"],
            "is_new_device": bool(r["is_new_device"]),
            "risk_indicators": inds,
            "event_status": r["event_status"],
            "source_module": r["source_module"],
            "details": dets,
            "created_at": _format_datetime(r["created_at"])
        })
    return events


def count_user_login_events(user_id: int) -> int:
    """Returns total successful login events recorded for the user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT COUNT(*) AS total
            FROM account_security_events
            WHERE user_id = %s AND event_type IN ('login_success', 'new_device_login');
        """, (user_id,))
        row = cur.fetchone()
    return int(row["total"]) if row else 0


def get_user_login_hours_history(user_id: int) -> List[int]:
    """Returns the hour-of-day (0-23 UTC) for historical successful logins."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT HOUR(created_at) AS hr
            FROM account_security_events
            WHERE user_id = %s AND event_type IN ('login_success', 'new_device_login')
            ORDER BY created_at DESC
            LIMIT 100;
        """, (user_id,))
        rows = cur.fetchall()
    return [int(r["hr"]) for r in rows]


# -----------------------------------------------------------------------------
# 3. Threat Alerts (Account Security)
# -----------------------------------------------------------------------------

def create_security_threat_alert(
    user_id: int,
    title: str,
    summary: str,
    severity: str,
    incident_reference: str,
    recommended_action: str
) -> Optional[int]:
    """
    Creates an account security threat alert with duplicate suppression.
    Checks if an alert with the same incident_reference already exists for the user.
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id FROM threat_alerts
            WHERE user_id = %s AND incident_reference = %s;
        """, (user_id, incident_reference))
        existing = cur.fetchone()
        if existing:
            return existing["id"]

        cur.execute("""
            INSERT INTO threat_alerts (
                user_id, title, summary, severity,
                module_source, is_read, incident_reference,
                recommended_action
            ) VALUES (
                %s, %s, %s, %s, 'account_security', FALSE, %s, %s
            );
        """, (user_id, title, summary, severity, incident_reference, recommended_action))
        alert_id = cur.lastrowid
        conn.commit()

    return alert_id


def list_user_security_alerts(user_id: int, unread_only: bool = False, limit: int = 20) -> List[Dict[str, Any]]:
    """Retrieves account security alerts for the user."""
    conn = get_db()
    query = """
        SELECT id, user_id, title, summary, severity, module_source,
               is_read, incident_reference, recommended_action, created_at, read_at
        FROM threat_alerts
        WHERE user_id = %s AND module_source = 'account_security'
    """
    params: List[Any] = [user_id]
    if unread_only:
        query += " AND is_read = FALSE"
    query += " ORDER BY created_at DESC LIMIT %s;"
    params.append(max(1, min(limit, 50)))

    with conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = cur.fetchall()

    return [{
        "id": r["id"],
        "user_id": r["user_id"],
        "title": r["title"],
        "summary": r["summary"],
        "severity": r["severity"],
        "module_source": r["module_source"],
        "is_read": bool(r["is_read"]),
        "incident_reference": r["incident_reference"],
        "recommended_action": r["recommended_action"],
        "created_at": _format_datetime(r["created_at"]),
        "read_at": _format_datetime(r["read_at"])
    } for r in rows]


def mark_security_alert_read(user_id: int, alert_id: int) -> bool:
    """Marks a security alert as read for an authenticated user."""
    conn = get_db()
    now_utc = datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE threat_alerts
            SET is_read = TRUE, read_at = %s
            WHERE id = %s AND user_id = %s;
        """, (now_utc, alert_id, user_id))
        updated = cur.rowcount > 0
        conn.commit()
    return updated


# -----------------------------------------------------------------------------
# 4. Account Security Evaluations (Explainable Screening Score)
# -----------------------------------------------------------------------------

def save_security_evaluation(
    evaluation_id: str,
    user_id: int,
    risk_score: Optional[int],
    risk_tier: str,
    is_inconclusive: bool,
    evaluation_reason: str,
    active_indicators: List[Dict[str, Any]],
    recommendations: List[Dict[str, Any]],
    total_events_analyzed: int,
    status: str = "evaluated",
    screening_title: str = "Explainable Account Security Screening Score"
) -> Dict[str, Any]:
    """Persists a deterministic account security risk screening evaluation."""
    conn = get_db()
    inds_json = json.dumps(active_indicators, ensure_ascii=False)
    recs_json = json.dumps(recommendations, ensure_ascii=False)
    now_utc = datetime.now(timezone.utc)

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier,
                is_inconclusive, status, screening_title, evaluation_reason,
                active_indicators, recommendations, total_events_analyzed, evaluated_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
        """, (
            evaluation_id, user_id, risk_score, risk_tier,
            is_inconclusive, status, screening_title, evaluation_reason,
            inds_json, recs_json, total_events_analyzed, now_utc
        ))
        conn.commit()

    return {
        "evaluation_id": evaluation_id,
        "user_id": user_id,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "is_inconclusive": is_inconclusive,
        "status": status,
        "screening_title": screening_title,
        "evaluation_reason": evaluation_reason,
        "active_indicators": active_indicators,
        "recommendations": recommendations,
        "total_events_analyzed": total_events_analyzed,
        "evaluated_at": _format_datetime(now_utc)
    }


def get_latest_security_evaluation(user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves the most recent account security risk evaluation for the user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, evaluation_id, user_id, risk_score, risk_tier,
                   is_inconclusive, status, screening_title, evaluation_reason,
                   active_indicators, recommendations, total_events_analyzed, evaluated_at
            FROM account_security_evaluations
            WHERE user_id = %s
            ORDER BY evaluated_at DESC
            LIMIT 1;
        """, (user_id,))
        row = cur.fetchone()

    if not row:
        return None

    inds = json.loads(row["active_indicators"]) if isinstance(row["active_indicators"], str) else (row["active_indicators"] or [])
    recs = json.loads(row["recommendations"]) if isinstance(row["recommendations"], str) else (row["recommendations"] or [])

    return {
        "id": row["id"],
        "evaluation_id": row["evaluation_id"],
        "user_id": row["user_id"],
        "risk_score": row["risk_score"],
        "risk_tier": row["risk_tier"],
        "is_inconclusive": bool(row["is_inconclusive"]),
        "status": row.get("status") or ("inconclusive" if row["is_inconclusive"] else "evaluated"),
        "screening_title": row.get("screening_title") or "Explainable Account Security Screening Score",
        "evaluation_reason": row["evaluation_reason"],
        "active_indicators": inds,
        "recommendations": recs,
        "total_events_analyzed": row["total_events_analyzed"],
        "evaluated_at": _format_datetime(row["evaluated_at"])
    }


# -----------------------------------------------------------------------------
# 5. Account Timezone & Login Timestamp History (Feature D & Time Analysis)
# -----------------------------------------------------------------------------

def get_user_timezone(user_id: int) -> Optional[str]:
    """Retrieves the configured IANA timezone for the user (e.g. 'Asia/Kolkata', 'UTC')."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT timezone FROM users WHERE id = %s;", (user_id,))
        row = cur.fetchone()
    return row["timezone"] if row and row.get("timezone") else None


def set_user_timezone(user_id: int, tz_name: str) -> bool:
    """Updates the user's configured IANA timezone."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("UPDATE users SET timezone = %s WHERE id = %s;", (tz_name, user_id))
        updated = cur.rowcount > 0
        conn.commit()
    return updated


def get_user_login_datetimes_history(user_id: int, limit: int = 100) -> List[datetime]:
    """Returns datetime objects (UTC) for historical successful logins."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT created_at
            FROM account_security_events
            WHERE user_id = %s AND event_type IN ('login_success', 'new_device_login')
            ORDER BY created_at DESC
            LIMIT %s;
        """, (user_id, limit))
        rows = cur.fetchall()

    datetimes = []
    for r in rows:
        dt = r["created_at"]
        if isinstance(dt, datetime):
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            datetimes.append(dt)
    return datetimes


# -----------------------------------------------------------------------------
# 6. Telemetry Lifecycle & Configurable Retention Pruning
# -----------------------------------------------------------------------------

def prune_expired_security_telemetry(retention_days: int = 90) -> Dict[str, int]:
    """
    Prunes security telemetry events, evaluations, and expired/revoked device
    identifiers older than the configured retention period (default: 90 days).
    """
    conn = get_db()
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    results = {}

    with conn.cursor() as cur:
        cur.execute("DELETE FROM account_security_events WHERE created_at < %s;", (cutoff,))
        results["events_pruned"] = cur.rowcount

        cur.execute("DELETE FROM account_security_evaluations WHERE evaluated_at < %s;", (cutoff,))
        results["evaluations_pruned"] = cur.rowcount

        cur.execute("""
            DELETE FROM user_device_identifiers 
            WHERE expires_at < %s OR (is_revoked = TRUE AND revoked_at < %s);
        """, (cutoff, cutoff))
        results["device_tokens_pruned"] = cur.rowcount

        conn.commit()

    return results


