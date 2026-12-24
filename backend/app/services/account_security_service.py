"""
IDGuard Account Security Monitoring Service (Module 07)
Provides full-stack account security monitoring, explainable rule-based account takeover (ATO)
detection, privacy-preserving device recognition, deterministic screening scoring,
and real-time threat alert dispatching with duplicate suppression.

Non-negotiable Safeguards (Milestone 12.1 Audited):
1. A changing IP address alone never proves account takeover (recorded as observation).
2. A new device alone never establishes compromise (recorded as observation).
3. Insufficient historical data is never classified as confirmed low risk (returns null score and 'insufficient_data' tier).
4. Accounts are never automatically locked based solely on an experimental risk screening score.
5. All scores and indicators are deterministic, evidence-aware, explainable, and reproducible.
6. The score is titled 'Explainable Account Security Screening Score' and does not claim to be a calibrated probability.
7. Timezone conversion uses the account's configured IANA timezone; missing timezone produces an inconclusive time check.
"""
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple
from zoneinfo import ZoneInfo

from .device_detection import (
    parse_coarse_user_agent,
    compute_device_fingerprint,
    compute_browser_profile_fingerprint,
    generate_first_party_device_id,
    hash_device_identifier,
    compute_identity_correlation_hash,
    DEVICE_ID_COOKIE_NAME,
    DEVICE_ID_MAX_AGE_SECONDS
)
from . import account_security_repository as repo
from ..db import get_db

# Score Tier Boundaries
RISK_TIER_LOW = "low"                        # 0 - 24
RISK_TIER_MODERATE = "moderate"              # 25 - 49
RISK_TIER_HIGH = "high"                      # 50 - 74
RISK_TIER_CRITICAL = "critical"              # 75 - 100
RISK_TIER_INSUFFICIENT_DATA = "insufficient_data"

STATUS_EVALUATED = "evaluated"
STATUS_INCONCLUSIVE = "inconclusive"
SCREENING_SCORE_TITLE = "Explainable Account Security Screening Score"


def determine_risk_tier(score: Optional[int]) -> str:
    """Classifies risk score into deterministic tier."""
    if score is None:
        return RISK_TIER_INSUFFICIENT_DATA
    if score >= 75:
        return RISK_TIER_CRITICAL
    if score >= 50:
        return RISK_TIER_HIGH
    if score >= 25:
        return RISK_TIER_MODERATE
    return RISK_TIER_LOW


# -----------------------------------------------------------------------------
# 1. Real-Time Event Hooks (Called by Auth & Session Workflows)
# -----------------------------------------------------------------------------

def process_login_success(
    user_id: int,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None,
    prior_failed_attempts: int = 0,
    raw_device_id_cookie: Optional[str] = None
) -> Dict[str, Any]:
    """
    Hook executed upon successful user authentication.
    - Recognizes browser profile via coarse User-Agent metadata (browser family, OS family, category)
    - Manages first-party cryptographically random device identifier cookie
    - Detects first-seen vs known device / browser profile
    - Checks if successful login followed repeated failures
    - Records security event and triggers alerts if concerning pattern exists
    """
    coarse = parse_coarse_user_agent(user_agent_str)
    fp_hash = compute_device_fingerprint(
        user_id,
        coarse["browser_family"],
        coarse["os_family"],
        coarse["device_category"]
    )

    # 1. Browser Profile Recognition (coarse metadata)
    device_record, is_new_profile = repo.upsert_known_device(
        user_id=user_id,
        device_fingerprint_hash=fp_hash,
        browser_family=coarse["browser_family"],
        browser_version_family=coarse["browser_version_family"],
        os_family=coarse["os_family"],
        device_category=coarse["device_category"]
    )

    # 2. First-Party Random Device Identifier Token (Cookie-based, 128+ bits entropy)
    issued_device_id = None
    is_new_device_token = False
    if raw_device_id_cookie:
        dev_token_hash = hash_device_identifier(raw_device_id_cookie)
        existing_dev_token = repo.get_device_identifier(user_id, dev_token_hash)
        if existing_dev_token and not existing_dev_token.get("is_revoked"):
            # Existing active recognized device token
            repo.upsert_device_identifier(
                user_id=user_id,
                device_identifier_hash=dev_token_hash,
                browser_family=coarse["browser_family"],
                os_family=coarse["os_family"],
                device_category=coarse["device_category"]
            )
            issued_device_id = raw_device_id_cookie
            is_new_device_token = False
        else:
            # Token missing, revoked, or invalid -> issue new
            issued_device_id = generate_first_party_device_id()
            new_hash = hash_device_identifier(issued_device_id)
            repo.upsert_device_identifier(
                user_id=user_id,
                device_identifier_hash=new_hash,
                browser_family=coarse["browser_family"],
                os_family=coarse["os_family"],
                device_category=coarse["device_category"]
            )
            is_new_device_token = True
    else:
        # Client provided no token -> issue fresh first-party device identifier
        issued_device_id = generate_first_party_device_id()
        new_hash = hash_device_identifier(issued_device_id)
        repo.upsert_device_identifier(
            user_id=user_id,
            device_identifier_hash=new_hash,
            browser_family=coarse["browser_family"],
            os_family=coarse["os_family"],
            device_category=coarse["device_category"]
        )
        is_new_device_token = True

    risk_indicators = []
    event_severity = "low"
    event_type = "new_device_login" if is_new_profile else "login_success"

    # Observation: New browser profile
    if is_new_profile:
        risk_indicators.append({
            "name": "NEW_DEVICE_OBSERVATION",
            "severity": "low",
            "points": 10,
            "weight": 10,
            "reason": f"First-time authentication from {coarse['browser_family']} on {coarse['os_family']} ({coarse['device_category']}).",
            "recommended_action": "Review recognized devices in Account Security."
        })

    # Indicator: Successful login following multiple failures
    if prior_failed_attempts >= 3:
        sev = "high" if is_new_profile else "medium"
        weight = 24 if is_new_profile else 20
        event_severity = sev
        risk_indicators.append({
            "name": "LOGIN_AFTER_MULTIPLE_FAILURES",
            "severity": sev,
            "points": weight,
            "weight": weight,
            "reason": f"Successful authentication established immediately after {prior_failed_attempts} failed login attempts.",
            "recommended_action": "Verify whether you initiated these attempts and consider updating your password."
        })

        # Generate alert with duplicate suppression
        date_hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
        repo.create_security_threat_alert(
            user_id=user_id,
            title="Login Established Following Repeated Failures",
            summary=f"A successful login was recorded for your account following {prior_failed_attempts} failed attempts from {coarse['browser_family']} ({coarse['os_family']}).",
            severity="warning" if sev == "medium" else "critical",
            incident_reference=f"SEC-ATO-{user_id}-LOGIN_AFTER_FAILURES-{date_hour}",
            recommended_action="If this login was not authorized by you, terminate active sessions and reset your password immediately."
        )

    # Indicator: Rapid session creation burst (within 10m)
    ten_mins_ago = datetime.now(timezone.utc) - timedelta(minutes=10)
    recent_events = repo.get_recent_user_events(user_id, ten_mins_ago)
    recent_logins = [e for e in recent_events if e["event_type"] in ("login_success", "new_device_login")]
    if len(recent_logins) >= 3:
        event_severity = "high"
        risk_indicators.append({
            "name": "RAPID_SESSION_CREATION",
            "severity": "high",
            "points": 20,
            "weight": 20,
            "reason": f"Unusually rapid session creation: {len(recent_logins) + 1} sessions established in the last 10 minutes.",
            "recommended_action": "Review active sessions and revoke any unexpected connections."
        })
        date_hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
        repo.create_security_threat_alert(
            user_id=user_id,
            title="Rapid Authentication & Session Burst Detected",
            summary=f"{len(recent_logins) + 1} authentication sessions were created in under 10 minutes for your account.",
            severity="warning",
            incident_reference=f"SEC-ATO-{user_id}-RAPID_SESSIONS-{date_hour}",
            recommended_action="Check your active sessions and terminate any redundant or unknown sessions."
        )

    # Record the security event
    event = repo.record_security_event(
        user_id=user_id,
        event_type=event_type,
        severity=event_severity,
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        device_fingerprint_hash=fp_hash,
        is_new_device=is_new_profile,
        risk_indicators=risk_indicators,
        event_status="flagged" if risk_indicators else "normal",
        details={
            "prior_failed_attempts": prior_failed_attempts,
            "device_id": device_record.get("id"),
            "browser_version_family": coarse["browser_version_family"],
            "is_new_device_token": is_new_device_token
        }
    )

    return {
        "event": event,
        "device": device_record,
        "is_new_device": is_new_profile,
        "device_fingerprint_hash": fp_hash,
        "browser_profile_hash": fp_hash,
        "issued_device_id": issued_device_id,
        "is_new_device_token": is_new_device_token
    }


def process_login_failure(
    attempted_email: str,
    user_id: Optional[int] = None,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None,
    current_failed_attempts: int = 1,
    is_account_locked: bool = False
) -> Dict[str, Any]:
    """
    Hook executed upon failed user authentication.
    - Preserves unauthenticated attacker opacity (generic responses maintained)
    - Records failed attempt event in account security ledger
    - For unknown accounts, derives HMAC correlation hash and omits plaintext email
    - Detects multiple failed logins within 15 minutes and account lockouts
    - Triggers threat alerts synchronously if threshold crossed
    """
    coarse = parse_coarse_user_agent(user_agent_str)
    fp_hash = compute_device_fingerprint(
        user_id,
        coarse["browser_family"],
        coarse["os_family"],
        coarse["device_category"]
    ) if user_id else None

    # Correlation hash for unknown accounts
    ident_hash = compute_identity_correlation_hash(attempted_email) if attempted_email else None

    risk_indicators = []
    severity = "low"

    if current_failed_attempts >= 5 or is_account_locked:
        severity = "critical"
        risk_indicators.append({
            "name": "ACCOUNT_LOCKOUT_TRIGGERED",
            "severity": "critical",
            "points": 35,
            "weight": 35,
            "reason": f"Account temporarily locked following {current_failed_attempts} consecutive failed authentication attempts.",
            "recommended_action": "Wait for lockout duration or reset your password if suspicious."
        })
        if user_id:
            date_hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
            repo.create_security_threat_alert(
                user_id=user_id,
                title="Account Temporarily Locked Due to Failed Logins",
                summary=f"Five or more failed login attempts were recorded from {ip_address or 'remote IP'}. The account has been locked for 15 minutes.",
                severity="critical",
                incident_reference=f"SEC-ATO-{user_id}-LOCKOUT-{date_hour}",
                recommended_action="If you did not initiate these attempts, change your password once the lock expires and review active sessions."
            )
    elif current_failed_attempts >= 3:
        severity = "medium"
        risk_indicators.append({
            "name": "MULTIPLE_FAILED_LOGINS",
            "severity": "medium",
            "points": 18,
            "weight": 18,
            "reason": f"{current_failed_attempts} failed authentication attempts recorded within a short window.",
            "recommended_action": "Ensure password accuracy and monitor for unauthorized activity."
        })
        if user_id:
            date_hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
            repo.create_security_threat_alert(
                user_id=user_id,
                title="Multiple Failed Login Attempts Detected",
                summary=f"{current_failed_attempts} failed login attempts have been recorded for your account.",
                severity="warning",
                incident_reference=f"SEC-ATO-{user_id}-FAILED_LOGINS-{date_hour}",
                recommended_action="Verify your credentials and check active sessions for unexpected connections."
            )

    event = repo.record_security_event(
        user_id=user_id,
        attempted_email=attempted_email if not user_id else None,
        event_type="login_failed",
        severity=severity,
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        device_fingerprint_hash=fp_hash,
        identifier_hash=ident_hash,
        is_new_device=False,
        risk_indicators=risk_indicators,
        event_status="flagged" if risk_indicators else "normal",
        details={
            "failed_attempts": current_failed_attempts,
            "is_account_locked": is_account_locked
        }
    )

    return {"event": event}


def process_password_change(
    user_id: int,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None
) -> Dict[str, Any]:
    """
    Hook executed upon successful password update.
    - Checks if password was changed within 24 hours of a new device login
    """
    coarse = parse_coarse_user_agent(user_agent_str)
    twenty_four_hours_ago = datetime.now(timezone.utc) - timedelta(hours=24)
    recent_events = repo.get_recent_user_events(user_id, twenty_four_hours_ago)
    
    new_device_recently = any(
        e.get("is_new_device") and e.get("event_type") in ("login_success", "new_device_login")
        for e in recent_events
    )

    risk_indicators = []
    severity = "low"

    if new_device_recently:
        severity = "high"
        risk_indicators.append({
            "name": "NEW_DEVICE_WITH_SENSITIVE_ACTION",
            "severity": "high",
            "points": 22,
            "weight": 22,
            "reason": "Password was changed shortly after authentication from a newly observed browser or device.",
            "recommended_action": "Verify that you authorized this password change and audit remaining active sessions."
        })
        date_hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
        repo.create_security_threat_alert(
            user_id=user_id,
            title="Password Modified from Recently Observed Device",
            summary="A password change was executed within 24 hours of a new device login on your account.",
            severity="critical",
            incident_reference=f"SEC-ATO-{user_id}-PW_CHANGE_NEW_DEV-{date_hour}",
            recommended_action="If you did not authorize this change, recover your account immediately."
        )

    event = repo.record_security_event(
        user_id=user_id,
        event_type="password_changed",
        severity=severity,
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        is_new_device=False,
        risk_indicators=risk_indicators,
        event_status="flagged" if risk_indicators else "normal",
        details={"new_device_prior": new_device_recently}
    )

    return {"event": event}


def process_session_created(
    user_id: int,
    session_id: int,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed upon session creation."""
    coarse = parse_coarse_user_agent(user_agent_str)
    event = repo.record_security_event(
        user_id=user_id,
        event_type="session_created",
        severity="low",
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        details={"session_id": session_id}
    )
    return {"event": event}


def process_session_renewed(
    user_id: int,
    session_id: int,
    ip_address: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed when session is refreshed or renewed."""
    event = repo.record_security_event(
        user_id=user_id,
        event_type="session_renewed",
        severity="low",
        ip_address=ip_address,
        details={"session_id": session_id}
    )
    return {"event": event}


def process_session_expired(
    user_id: Optional[int],
    session_id: int,
    ip_address: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed when an expired session token is accessed or purged."""
    event = repo.record_security_event(
        user_id=user_id,
        event_type="session_expired",
        severity="low",
        ip_address=ip_address,
        details={"session_id": session_id}
    )
    return {"event": event}


def process_logout(
    user_id: int,
    session_id: Optional[int] = None,
    ip_address: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed on explicit user logout."""
    event = repo.record_security_event(
        user_id=user_id,
        event_type="logout",
        severity="low",
        ip_address=ip_address,
        details={"session_id": session_id}
    )
    return {"event": event}


def process_session_revocation(
    user_id: int,
    revoked_session_id: Optional[int] = None,
    is_revoke_all: bool = False,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed upon session termination or bulk revocation."""
    coarse = parse_coarse_user_agent(user_agent_str)
    event_type = "all_sessions_revoked" if is_revoke_all else "session_revoked"
    
    event = repo.record_security_event(
        user_id=user_id,
        event_type=event_type,
        severity="low",
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        is_new_device=False,
        risk_indicators=[],
        event_status="normal",
        details={
            "revoked_session_id": revoked_session_id,
            "is_revoke_all": is_revoke_all
        }
    )
    return {"event": event}


def process_revoked_session_reuse(
    user_id: int,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed when an incoming request attempts to use a revoked/stale token."""
    coarse = parse_coarse_user_agent(user_agent_str)
    risk_indicators = [{
        "name": "REVOKED_SESSION_REUSE_ATTEMPT",
        "severity": "medium",
        "points": 35,
        "weight": 35,
        "reason": "An HTTP request attempted to access protected resources using a revoked or expired session token.",
        "recommended_action": "Check for stale browser tabs or unauthorized token replay attempts."
    }]

    event = repo.record_security_event(
        user_id=user_id,
        event_type="revoked_session_reuse",
        severity="medium",
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        is_new_device=False,
        risk_indicators=risk_indicators,
        event_status="flagged",
        details={"action": "unauthorized_token_access"}
    )
    return {"event": event}


def process_authz_failure(
    user_id: int,
    required_role: str,
    attempted_action: str,
    ip_address: Optional[str] = None,
    user_agent_str: Optional[str] = None
) -> Dict[str, Any]:
    """Hook executed upon unauthorized RBAC access attempt."""
    coarse = parse_coarse_user_agent(user_agent_str)
    event = repo.record_security_event(
        user_id=user_id,
        event_type="authz_failure",
        severity="medium",
        device_category=coarse["device_category"],
        browser_family=coarse["browser_family"],
        os_family=coarse["os_family"],
        ip_address=ip_address,
        details={
            "required_role": required_role,
            "attempted_action": attempted_action
        }
    )
    return {"event": event}


# -----------------------------------------------------------------------------
# 2. Explainable Rule-Based Risk Screening Engine (Feature E)
# -----------------------------------------------------------------------------

def evaluate_account_security_score(user_id: int) -> Dict[str, Any]:
    """
    Computes an Explainable Account Security Screening Score (0-100).
    Aggregates active indicators from recent activity (last 24 hours), avoiding double-counting
    through strict evidence tracking and indicator overlap rules.
    
    States:
    A. Sufficient history, no suspicious indicators:
       risk_score: 0, risk_tier: 'low', status: 'evaluated'
    B. Insufficient history (< 2 logins, no active takeover):
       risk_score: None (null in JSON), risk_tier: 'insufficient_data', status: 'inconclusive'
    C. Sufficient history with suspicious indicators:
       risk_score: calculated weighted score (1-100), risk_tier: 'low'|'moderate'|'high'|'critical', status: 'evaluated'
    """
    now_utc = datetime.now(timezone.utc)
    twenty_four_hours_ago = now_utc - timedelta(hours=24)
    one_hour_ago = now_utc - timedelta(hours=1)
    fifteen_mins_ago = now_utc - timedelta(minutes=15)

    recent_events_24h = repo.get_recent_user_events(user_id, twenty_four_hours_ago)
    total_historical_logins = repo.count_user_login_events(user_id)

    # 1. State B: Insufficient baseline check
    # If the user has fewer than 2 total logins and no severe active flags, return inconclusive state
    has_critical_event = any(e.get("severity") in ("high", "critical") for e in recent_events_24h)
    if total_historical_logins < 2 and not has_critical_event:
        evaluation_id = f"ASE-EVAL-{user_id}-{now_utc.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4).upper()}"
        evaluation = {
            "evaluation_id": evaluation_id,
            "user_id": user_id,
            "screening_title": SCREENING_SCORE_TITLE,
            "risk_score": None,
            "risk_tier": RISK_TIER_INSUFFICIENT_DATA,
            "status": STATUS_INCONCLUSIVE,
            "is_inconclusive": True,
            "evaluation_reason": "Insufficient activity history: Account routine baseline is not yet established. Activity cannot be confirmed against normal patterns.",
            "active_indicators": [],
            "recommendations": [
                {
                    "title": "Establish Account Baseline",
                    "description": "Log in regularly and configure recognized devices to establish routine monitoring baselines.",
                    "priority": "low",
                    "action_type": "view_activity"
                }
            ],
            "total_events_analyzed": len(recent_events_24h)
        }
        repo.save_security_evaluation(
            evaluation_id=evaluation_id,
            user_id=user_id,
            risk_score=None,
            risk_tier=RISK_TIER_INSUFFICIENT_DATA,
            is_inconclusive=True,
            status=STATUS_INCONCLUSIVE,
            screening_title=SCREENING_SCORE_TITLE,
            evaluation_reason=evaluation["evaluation_reason"],
            active_indicators=evaluation["active_indicators"],
            recommendations=evaluation["recommendations"],
            total_events_analyzed=len(recent_events_24h)
        )
        return evaluation

    # 2. Rule evaluation over recent events (Evidence-Aware)
    active_indicators: List[Dict[str, Any]] = []
    seen_indicator_names = set()
    used_evidence_event_ids = set()

    # Evidence subsets
    recent_failed_15m = [
        e for e in recent_events_24h 
        if e["created_at"] >= fifteen_mins_ago.isoformat() and e["event_type"] == "login_failed"
    ]
    recent_logins_24h = [
        e for e in recent_events_24h 
        if e["event_type"] in ("login_success", "new_device_login")
    ]
    recent_failures_followed = [
        e for e in recent_events_24h
        if e["created_at"] >= one_hour_ago.isoformat()
        and any(ind.get("name") == "LOGIN_AFTER_MULTIPLE_FAILURES" for ind in e.get("risk_indicators", []))
    ]

    # Rule B: Successful login following multiple failures (last 1h)
    login_after_failures_active = False
    consumed_failure_event_ids = set()
    if recent_failures_followed:
        most_recent = recent_failures_followed[0]
        ind_data = next((i for i in most_recent.get("risk_indicators", []) if i.get("name") == "LOGIN_AFTER_MULTIPLE_FAILURES"), None)
        
        # Collect failed logins immediately preceding this login as evidence
        preceding_failures = [
            e["event_id"] for e in recent_events_24h 
            if e["event_type"] == "login_failed" and e["created_at"] <= most_recent["created_at"]
        ][:5]
        consumed_failure_event_ids.update(preceding_failures)
        evidence_ids = [most_recent["event_id"]] + preceding_failures

        active_indicators.append({
            "name": "LOGIN_AFTER_MULTIPLE_FAILURES",
            "severity": ind_data["severity"] if ind_data else "medium",
            "points": 24,
            "weight": 24,
            "reason": ind_data["reason"] if ind_data else "Successful authentication established immediately after repeated failures.",
            "recommended_action": "Confirm whether you initiated these attempts and review active sessions.",
            "evidence_event_ids": evidence_ids
        })
        seen_indicator_names.add("LOGIN_AFTER_MULTIPLE_FAILURES")
        used_evidence_event_ids.update(evidence_ids)
        login_after_failures_active = True

    # Rule A: Recent Failed Logins (last 15m)
    # Overlap rule: Do not double-count failed logins that were already consumed by LOGIN_AFTER_MULTIPLE_FAILURES
    unconsumed_failed_15m = [
        e for e in recent_failed_15m if e["event_id"] not in consumed_failure_event_ids
    ]
    if len(unconsumed_failed_15m) >= 5 or any(e["event_type"] == "login_failed" and e.get("details", {}).get("is_account_locked") for e in unconsumed_failed_15m):
        if "MULTIPLE_FAILED_LOGINS" not in seen_indicator_names:
            ev_ids = [e["event_id"] for e in unconsumed_failed_15m]
            active_indicators.append({
                "name": "MULTIPLE_FAILED_LOGINS",
                "severity": "critical",
                "points": 35,
                "weight": 35,
                "reason": f"{len(unconsumed_failed_15m)} uncoupled failed login attempts recorded within the last 15 minutes.",
                "recommended_action": "Check if an unauthorized party is trying passwords against your account.",
                "evidence_event_ids": ev_ids
            })
            seen_indicator_names.add("MULTIPLE_FAILED_LOGINS")
            used_evidence_event_ids.update(ev_ids)
    elif len(unconsumed_failed_15m) >= 3:
        if "MULTIPLE_FAILED_LOGINS" not in seen_indicator_names:
            ev_ids = [e["event_id"] for e in unconsumed_failed_15m]
            active_indicators.append({
                "name": "MULTIPLE_FAILED_LOGINS",
                "severity": "medium",
                "points": 18,
                "weight": 18,
                "reason": f"{len(unconsumed_failed_15m)} failed login attempts recorded within the last 15 minutes.",
                "recommended_action": "Verify your password and check for unauthorized login attempts.",
                "evidence_event_ids": ev_ids
            })
            seen_indicator_names.add("MULTIPLE_FAILED_LOGINS")
            used_evidence_event_ids.update(ev_ids)

    # Rule C: New device followed by sensitive action (last 24h)
    sensitive_with_new_dev = [
        e for e in recent_events_24h
        if any(ind.get("name") == "NEW_DEVICE_WITH_SENSITIVE_ACTION" for ind in e.get("risk_indicators", []))
    ]
    new_dev_sensitive_active = False
    if sensitive_with_new_dev and "NEW_DEVICE_WITH_SENSITIVE_ACTION" not in seen_indicator_names:
        ev_ids = [e["event_id"] for e in sensitive_with_new_dev]
        active_indicators.append({
            "name": "NEW_DEVICE_WITH_SENSITIVE_ACTION",
            "severity": "high",
            "points": 22,
            "weight": 22,
            "reason": "Password or account security settings were modified shortly after authentication from a new device.",
            "recommended_action": "Audit active sessions immediately and verify whether you initiated this security change.",
            "evidence_event_ids": ev_ids
        })
        seen_indicator_names.add("NEW_DEVICE_WITH_SENSITIVE_ACTION")
        used_evidence_event_ids.update(ev_ids)
        new_dev_sensitive_active = True

    # Rule D: Rapid Session Creation (last 1h)
    rapid_sessions = [
        e for e in recent_events_24h
        if e["created_at"] >= one_hour_ago.isoformat()
        and any(ind.get("name") == "RAPID_SESSION_CREATION" for ind in e.get("risk_indicators", []))
    ]
    if rapid_sessions and "RAPID_SESSION_CREATION" not in seen_indicator_names:
        ev_ids = [e["event_id"] for e in rapid_sessions]
        active_indicators.append({
            "name": "RAPID_SESSION_CREATION",
            "severity": "high",
            "points": 20,
            "weight": 20,
            "reason": "Multiple authentication sessions were established in rapid succession within short intervals.",
            "recommended_action": "Review active sessions and revoke any unnecessary or duplicate sessions.",
            "evidence_event_ids": ev_ids
        })
        seen_indicator_names.add("RAPID_SESSION_CREATION")
        used_evidence_event_ids.update(ev_ids)

    # Rule E: Multi-profile session surge (3+ distinct browser/OS in last 24h)
    distinct_browsers = {}
    for e in recent_logins_24h:
        b_key = f"{e.get('browser_family')}:{e.get('os_family')}"
        if e.get("browser_family") and b_key not in distinct_browsers:
            distinct_browsers[b_key] = e["event_id"]
    if len(distinct_browsers) >= 3 and "MULTI_PROFILE_SESSION_SURGE" not in seen_indicator_names:
        ev_ids = list(distinct_browsers.values())
        active_indicators.append({
            "name": "MULTI_PROFILE_SESSION_SURGE",
            "severity": "high",
            "points": 14,
            "weight": 14,
            "reason": f"Authentication activity detected across {len(distinct_browsers)} distinct browser/OS profiles in 24 hours.",
            "recommended_action": "Review recognized devices and revoke all unknown sessions.",
            "evidence_event_ids": ev_ids
        })
        seen_indicator_names.add("MULTI_PROFILE_SESSION_SURGE")
        used_evidence_event_ids.update(ev_ids)

    # Rule F: Revoked session reuse attempt (last 24h)
    revoked_reuse = [e for e in recent_events_24h if e["event_type"] == "revoked_session_reuse"]
    if revoked_reuse and "REVOKED_SESSION_REUSE_ATTEMPT" not in seen_indicator_names:
        ev_ids = [e["event_id"] for e in revoked_reuse]
        active_indicators.append({
            "name": "REVOKED_SESSION_REUSE_ATTEMPT",
            "severity": "medium",
            "points": 35,
            "weight": 35,
            "reason": "Protected resource access was attempted using a revoked or expired session token.",
            "recommended_action": "Verify client devices and clear stale browser caches.",
            "evidence_event_ids": ev_ids
        })
        seen_indicator_names.add("REVOKED_SESSION_REUSE_ATTEMPT")
        used_evidence_event_ids.update(ev_ids)

    # Rule G: Unusual login time analysis (Timezone-Aware)
    # Audited logic: converts UTC events to user's IANA timezone; handles daylight saving automatically.
    # If timezone is unconfigured or invalid, treats unusual login time as inconclusive (skipped).
    user_tz_name = repo.get_user_timezone(user_id)
    if user_tz_name and recent_logins_24h:
        try:
            user_tz = ZoneInfo(user_tz_name)
        except Exception:
            user_tz = None

        if user_tz and total_historical_logins >= 5:
            historical_dts = repo.get_user_login_datetimes_history(user_id, limit=50)
            # Historical hours in user's timezone (excluding current/latest login)
            historical_local_hours = [
                dt.astimezone(user_tz).hour
                for dt in historical_dts[1:]
            ]
            latest_login_ev = recent_logins_24h[0]
            latest_dt = datetime.fromisoformat(latest_login_ev["created_at"])
            if latest_dt.tzinfo is None:
                latest_dt = latest_dt.replace(tzinfo=timezone.utc)
            latest_local_dt = latest_dt.astimezone(user_tz)
            latest_local_hour = latest_local_dt.hour

            # Off-hours defined as 01:00 to 05:00 in the user's configured local timezone
            if latest_local_hour in (1, 2, 3, 4, 5) and not any(h in (1, 2, 3, 4, 5) for h in historical_local_hours):
                if "UNUSUAL_LOGIN_TIME" not in seen_indicator_names:
                    active_indicators.append({
                        "name": "UNUSUAL_LOGIN_TIME",
                        "severity": "low",
                        "points": 10,
                        "weight": 10,
                        "reason": f"Authentication occurred at {latest_local_hour:02d}:00 local time ({user_tz_name}), outside established routine hours.",
                        "recommended_action": "Confirm whether this off-hours access was initiated by you.",
                        "evidence_event_ids": [latest_login_ev["event_id"]]
                    })
                    seen_indicator_names.add("UNUSUAL_LOGIN_TIME")

    # Rule H: First-seen new device observation (last 24h)
    # Overlap rule: If LOGIN_AFTER_MULTIPLE_FAILURES or NEW_DEVICE_WITH_SENSITIVE_ACTION is already active,
    # the new device event is already penalized within higher-severity indicators. Suppress standalone observation.
    new_device_events = [e for e in recent_logins_24h if e.get("is_new_device")]
    if new_device_events and not login_after_failures_active and not new_dev_sensitive_active:
        if "NEW_DEVICE_OBSERVATION" not in seen_indicator_names:
            ev_ids = [e["event_id"] for e in new_device_events]
            active_indicators.append({
                "name": "NEW_DEVICE_OBSERVATION",
                "severity": "low",
                "points": 10,
                "weight": 10,
                "reason": "First-time authentication from a new browser or operating system recorded within the last 24 hours.",
                "recommended_action": "Review recognized devices in Account Security to confirm ownership.",
                "evidence_event_ids": ev_ids
            })
            seen_indicator_names.add("NEW_DEVICE_OBSERVATION")

    # Rule I: Suspicious event combination (concurrency of new device login and multiple failures)
    if "MULTIPLE_FAILED_LOGINS" in seen_indicator_names and any(e.get("is_new_device") for e in recent_logins_24h):
        if "SUSPICIOUS_EVENT_COMBINATION" not in seen_indicator_names:
            active_indicators.append({
                "name": "SUSPICIOUS_EVENT_COMBINATION",
                "severity": "high",
                "points": 20,
                "weight": 20,
                "reason": "Concurrent combination of repeated failed logins and authentication from an unrecognized device profile.",
                "recommended_action": "Audit account sessions and reset credentials if activity is unfamiliar.",
                "evidence_event_ids": list(used_evidence_event_ids)[:5]
            })
            seen_indicator_names.add("SUSPICIOUS_EVENT_COMBINATION")

    # Compute deterministic composite screening score (capped at 100)
    total_score = min(100, sum(ind["points"] for ind in active_indicators))
    tier = determine_risk_tier(total_score)

    # Formulate actionable recommendations
    recommendations = []
    if tier in (RISK_TIER_HIGH, RISK_TIER_CRITICAL):
        recommendations.append({
            "title": "Revoke All Other Active Sessions",
            "description": "Terminate any concurrent active sessions to prevent unauthorized persistence.",
            "priority": "critical",
            "action_type": "revoke_other_sessions"
        })
        recommendations.append({
            "title": "Update Account Password",
            "description": "Set a strong, uncompromised Argon2id password to secure your account credentials.",
            "priority": "high",
            "action_type": "change_password"
        })
    elif tier == RISK_TIER_MODERATE:
        recommendations.append({
            "title": "Review Recent Login Activity",
            "description": "Examine recent authentication events and verify IP and device records.",
            "priority": "medium",
            "action_type": "review_activity"
        })
        recommendations.append({
            "title": "Audit Recognized Devices",
            "description": "Verify your known devices list and remove any devices you no longer recognize.",
            "priority": "medium",
            "action_type": "review_devices"
        })
    else:
        recommendations.append({
            "title": "Account Security Standing Nominal",
            "description": "No active high-risk indicators detected. Continue monitoring regular login activity.",
            "priority": "low",
            "action_type": "maintain"
        })

    eval_reason = f"Account security evaluated: {tier.upper()} risk ({total_score}/100) across {len(active_indicators)} active indicator(s)."
    if total_score == 0:
        eval_reason = "Account security evaluated: Nominal standing with zero suspicious indicators detected."

    evaluation_id = f"ASE-EVAL-{user_id}-{now_utc.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4).upper()}"
    evaluation_result = {
        "evaluation_id": evaluation_id,
        "user_id": user_id,
        "screening_title": SCREENING_SCORE_TITLE,
        "risk_score": total_score,
        "risk_tier": tier,
        "status": STATUS_EVALUATED,
        "is_inconclusive": False,
        "evaluation_reason": eval_reason,
        "active_indicators": active_indicators,
        "recommendations": recommendations,
        "total_events_analyzed": len(recent_events_24h)
    }

    repo.save_security_evaluation(
        evaluation_id=evaluation_id,
        user_id=user_id,
        risk_score=total_score,
        risk_tier=tier,
        is_inconclusive=False,
        status=STATUS_EVALUATED,
        screening_title=SCREENING_SCORE_TITLE,
        evaluation_reason=eval_reason,
        active_indicators=active_indicators,
        recommendations=recommendations,
        total_events_analyzed=len(recent_events_24h)
    )

    return evaluation_result


# -----------------------------------------------------------------------------
# 3. Comprehensive Dashboard Overview Aggregator
# -----------------------------------------------------------------------------

def get_account_security_overview(
    user_id: int,
    current_session_id: Optional[int] = None,
    mask_ips: bool = True
) -> Dict[str, Any]:
    """
    Returns a unified, complete view of the user's account security:
    - Current risk evaluation & score breakdown
    - Active sessions with current session identification and masked IPs
    - Recognized browser profiles and device identifier tokens
    - Recent activity timeline with masked IPs
    - Unresolved security alerts
    - Actionable recommendations
    """
    eval_data = evaluate_account_security_score(user_id)
    known_profiles = repo.list_user_devices(user_id)
    device_tokens = repo.list_user_device_identifiers(user_id)
    recent_events = repo.list_user_security_events(user_id, limit=20, mask_ips=mask_ips)
    alerts = repo.list_user_security_alerts(user_id, unread_only=False, limit=10)

    # Fetch active sessions via auth service infrastructure
    from .auth_service import get_user_active_sessions
    sessions = get_user_active_sessions(user_id, current_session_id=current_session_id, mask_ips=mask_ips)

    # Compute stats
    suspicious_events_count = sum(1 for e in recent_events if e.get("event_status") == "flagged" or e.get("severity") in ("medium", "high", "critical"))
    unread_alerts_count = sum(1 for a in alerts if not a.get("is_read"))

    # Timezone
    user_tz = repo.get_user_timezone(user_id) or "UTC"

    return {
        "user_id": user_id,
        "screening_title": eval_data.get("screening_title", SCREENING_SCORE_TITLE),
        "monitoring_model": "Event-driven account security monitoring",
        "risk_score": eval_data["risk_score"],
        "risk_tier": eval_data["risk_tier"],
        "status": eval_data.get("status", "evaluated"),
        "is_inconclusive": eval_data["is_inconclusive"],
        "evaluation_reason": eval_data["evaluation_reason"],
        "active_indicators": eval_data["active_indicators"],
        "recommendations": eval_data["recommendations"],
        "total_active_sessions": len(sessions),
        "total_recognized_devices": len(known_profiles),
        "total_device_tokens": len(device_tokens),
        "total_suspicious_events": suspicious_events_count,
        "unread_alerts_count": unread_alerts_count,
        "configured_timezone": user_tz,
        "sessions": sessions,
        "devices": known_profiles,
        "device_tokens": device_tokens,
        "recent_activity": recent_events,
        "alerts": alerts
    }
