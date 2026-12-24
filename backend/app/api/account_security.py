"""
IDGuard Account Security Monitoring REST API Blueprint (Module 07)
Provides secure, database-backed REST endpoints for:
- Event-driven account security overview & screening posture
- Chronological login and security event activity with privacy-preserving IP masking
- Recognized browser profiles vs first-party device identifier tokens
- Real-time threat alerts with duplicate suppression
- Deterministic explainable risk screening score breakdown
- Active session auditing & remote revocation
- Account timezone configuration for local-time analysis
"""
from zoneinfo import ZoneInfo
from flask import Blueprint, request, jsonify, g, current_app
from ..utils.security import login_required, csrf_protect, get_client_ip
from ..services.account_security_service import (
    get_account_security_overview,
    evaluate_account_security_score
)
from ..services import account_security_repository as repo
from ..services.auth_service import (
    get_user_active_sessions,
    revoke_session_by_id,
    revoke_all_sessions
)

account_security_bp = Blueprint("account_security", __name__, url_prefix="/v1/account-security")


@account_security_bp.route("/overview", methods=["GET"])
@login_required
def get_overview():
    """
    Returns unified account security posture:
    - Explainable Account Security Screening Score (or null if baseline inconclusive)
    - Active sessions count & records (IP-masked by default)
    - Recognized browser profiles and device identifier tokens
    - Recent activity timeline
    - Unresolved security alerts
    - Actionable recommendations
    """
    unmask = request.args.get("unmask", "false").lower() in ("true", "1")
    try:
        data = get_account_security_overview(
            user_id=g.current_user["id"],
            current_session_id=getattr(g, "session_id", None),
            mask_ips=not unmask
        )
        return jsonify({
            "status": "success",
            "data": data
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving account security overview: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve account security overview."}), 500


@account_security_bp.route("/activity", methods=["GET"])
@login_required
def get_activity():
    """
    Returns chronological security events for the authenticated user.
    IP addresses are masked by default (use ?unmask=true to reveal).
    Supports limit query parameter (default: 50).
    """
    limit = request.args.get("limit", 50, type=int)
    event_type = request.args.get("type", None, type=str)
    unmask = request.args.get("unmask", "false").lower() in ("true", "1")

    try:
        events = repo.list_user_security_events(
            user_id=g.current_user["id"],
            limit=limit,
            event_type=event_type,
            mask_ips=not unmask
        )
        return jsonify({
            "status": "success",
            "count": len(events),
            "data": events
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving account security activity: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve activity history."}), 500


@account_security_bp.route("/devices", methods=["GET"])
@login_required
def get_devices():
    """
    Returns recognized browser profiles for the authenticated user.
    Accurately identified as coarse browser-profile fingerprints, NOT physical hardware identifiers.
    """
    try:
        devices = repo.list_user_devices(user_id=g.current_user["id"])
        return jsonify({
            "status": "success",
            "count": len(devices),
            "data": devices
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving recognized browser profiles: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve recognized devices."}), 500


@account_security_bp.route("/device-tokens", methods=["GET"])
@login_required
def get_device_tokens():
    """
    Returns first-party cryptographically random device identifier tokens for the user.
    Stored only as SHA-256 hashes with expiration and revocation metadata.
    """
    try:
        tokens = repo.list_user_device_identifiers(user_id=g.current_user["id"])
        return jsonify({
            "status": "success",
            "count": len(tokens),
            "data": tokens
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving device identifier tokens: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve device tokens."}), 500


@account_security_bp.route("/device-tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
@csrf_protect
def revoke_device_token(token_id: int):
    """Revokes a recognized first-party device identifier token."""
    try:
        revoked = repo.revoke_device_identifier(user_id=g.current_user["id"], device_identifier_id=token_id)
        if not revoked:
            return jsonify({"status": "error", "message": "Device token not found or already revoked."}), 404
        return jsonify({
            "status": "success",
            "message": "Device identifier token revoked successfully."
        }), 200
    except Exception as e:
        current_app.logger.error("Error revoking device token: %s", e)
        return jsonify({"status": "error", "message": "Failed to revoke device token."}), 500


@account_security_bp.route("/alerts", methods=["GET"])
@login_required
def get_alerts():
    """
    Returns account security threat alerts for the authenticated user.
    Generated synchronously upon event triggers with duplicate suppression.
    """
    unread_only = request.args.get("unread", "false").lower() in ("true", "1")
    limit = request.args.get("limit", 20, type=int)

    try:
        alerts = repo.list_user_security_alerts(
            user_id=g.current_user["id"],
            unread_only=unread_only,
            limit=limit
        )
        return jsonify({
            "status": "success",
            "count": len(alerts),
            "data": alerts
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving account security alerts: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve security alerts."}), 500


@account_security_bp.route("/alerts/<int:alert_id>/read", methods=["POST"])
@login_required
@csrf_protect
def mark_alert_read(alert_id: int):
    """Marks a specific security alert as read."""
    try:
        updated = repo.mark_security_alert_read(
            user_id=g.current_user["id"],
            alert_id=alert_id
        )
        if not updated:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404

        return jsonify({
            "status": "success",
            "message": "Alert marked as read."
        }), 200
    except Exception as e:
        current_app.logger.error("Error marking alert read: %s", e)
        return jsonify({"status": "error", "message": "Failed to update alert status."}), 500


@account_security_bp.route("/score", methods=["GET"])
@login_required
def get_security_score():
    """
    Computes and returns the Explainable Account Security Screening Score (0-100)
    with active indicators, point contributions, and evidence event references.
    Returns risk_score: null when account history is insufficient (< 2 logins).
    """
    try:
        evaluation = evaluate_account_security_score(user_id=g.current_user["id"])
        return jsonify({
            "status": "success",
            "data": evaluation
        }), 200
    except Exception as e:
        current_app.logger.error("Error computing account security score: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to evaluate account security score."}), 500


@account_security_bp.route("/timezone", methods=["GET", "POST"])
@login_required
def manage_timezone():
    """
    GET: Returns the user's configured IANA timezone.
    POST: Updates the user's configured IANA timezone (requires CSRF).
    """
    if request.method == "GET":
        tz = repo.get_user_timezone(g.current_user["id"]) or "UTC"
        return jsonify({
            "status": "success",
            "data": {"timezone": tz}
        }), 200

    # POST update
    # Manual CSRF verification for dual-method endpoint
    from ..utils.security import hash_token
    session_token = request.cookies.get("idguard_session")
    if session_token:
        csrf_header = request.headers.get("X-CSRF-Token")
        if not csrf_header or hash_token(csrf_header) != g.current_user.get("csrf_token_hash"):
            return jsonify({"status": "error", "message": "Invalid or missing CSRF token."}), 403

    data = request.get_json() or {}
    tz_input = (data.get("timezone") or "").strip()
    if not tz_input:
        return jsonify({"status": "error", "message": "Timezone is required."}), 422

    try:
        ZoneInfo(tz_input)
    except Exception:
        return jsonify({"status": "error", "message": f"'{tz_input}' is not a valid IANA timezone."}), 422

    repo.set_user_timezone(g.current_user["id"], tz_input)
    return jsonify({
        "status": "success",
        "message": f"Account timezone updated to {tz_input}."
    }), 200


@account_security_bp.route("/sessions", methods=["GET"])
@login_required
def get_sessions():
    """
    Returns active sessions for the user with current session identification.
    IP addresses are masked by default (?unmask=true reveals raw IP).
    """
    unmask = request.args.get("unmask", "false").lower() in ("true", "1")
    try:
        sessions = get_user_active_sessions(
            user_id=g.current_user["id"],
            current_session_id=getattr(g, "session_id", None),
            mask_ips=not unmask
        )
        return jsonify({
            "status": "success",
            "count": len(sessions),
            "data": sessions
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving active sessions: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve active sessions."}), 500


@account_security_bp.route("/sessions/revoke", methods=["POST"])
@login_required
@csrf_protect
def revoke_remote_session():
    """
    Revokes a specific session belonging to the user.
    Enforces user ownership, CSRF protection, and prevents self-revocation.
    """
    data = request.get_json() or {}
    target_session_id = data.get("session_id")

    if not target_session_id:
        return jsonify({"status": "error", "message": "Missing 'session_id'."}), 422

    try:
        target_id = int(target_session_id)
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid 'session_id'."}), 422

    current_sid = getattr(g, "session_id", None)
    if current_sid and target_id == current_sid:
        return jsonify({
            "status": "error",
            "message": "Cannot revoke the current active session. Use logout instead."
        }), 400

    revoked = revoke_session_by_id(g.current_user["id"], target_id)
    if not revoked:
        return jsonify({"status": "error", "message": "Session not found or already expired."}), 404

    return jsonify({
        "status": "success",
        "message": "Session revoked successfully."
    }), 200


@account_security_bp.route("/sessions/revoke-all", methods=["POST"])
@login_required
@csrf_protect
def revoke_all_other():
    """
    Revokes all active sessions for the user except the current one.
    Preserves current session.
    """
    current_sid = getattr(g, "session_id", None)
    count = revoke_all_sessions(g.current_user["id"], current_session_id=current_sid)

    return jsonify({
        "status": "success",
        "message": f"Successfully revoked {count} other active session(s)."
    }), 200
