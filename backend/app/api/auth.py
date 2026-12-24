"""
IDGuard Authentication and Account Management REST API Blueprint
Provides endpoints for registration, login, session termination, profile management,
active session revocation, and security audit logs.
"""
from typing import Optional, Dict, Any
from flask import Blueprint, request, jsonify, make_response, current_app, g
from ..limiter import limiter
from ..services.auth_service import (
    register_user,
    authenticate_user,
    terminate_session,
    revoke_session_by_id,
    revoke_all_sessions,
    get_user_active_sessions,
    change_user_password,
    update_user_profile,
    get_user_audit_logs,
    validate_password_strength
)
from ..utils.security import (
    login_required,
    roles_required,
    admin_required,
    csrf_protect,
    get_client_ip,
    SESSION_COOKIE_NAME,
    CSRF_COOKIE_NAME
)

auth_bp = Blueprint("auth", __name__, url_prefix="/v1/auth")


def set_auth_cookies(response, raw_session_token: str, raw_csrf_token: str, raw_device_id_token: Optional[str] = None):
    """Configures secure HttpOnly session cookie, accessible CSRF cookie, and HttpOnly device identifier cookie."""
    is_prod = (current_app.config.get("ENV") == "production")
    
    # 7-day session cookie
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        max_age=86400 * 7,
        httponly=True,
        secure=is_prod,
        samesite="Lax",
        path="/"
    )
    
    # Client-readable CSRF token cookie
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=raw_csrf_token,
        max_age=86400 * 7,
        httponly=False,
        secure=is_prod,
        samesite="Lax",
        path="/"
    )

    # 90-day first-party device identifier cookie (HttpOnly, Secure in prod, SameSite=Lax)
    if raw_device_id_token:
        from ..services.device_detection import DEVICE_ID_COOKIE_NAME, DEVICE_ID_MAX_AGE_SECONDS
        response.set_cookie(
            key=DEVICE_ID_COOKIE_NAME,
            value=raw_device_id_token,
            max_age=DEVICE_ID_MAX_AGE_SECONDS,
            httponly=True,
            secure=is_prod,
            samesite="Lax",
            path="/"
        )


def clear_auth_cookies(response):
    """Clears both session and CSRF cookies."""
    response.set_cookie(SESSION_COOKIE_NAME, "", max_age=0, httponly=True, path="/")
    response.set_cookie(CSRF_COOKIE_NAME, "", max_age=0, httponly=False, path="/")


@auth_bp.route("/register", methods=["POST"])
@limiter.limit(lambda: current_app.config.get("RATELIMIT_AUTH_REGISTER", "10/minute"))
def register():
    """Registers a new user account with Argon2id password hashing."""
    if not request.is_json:
        return jsonify({"status": "error", "message": "Content-Type must be application/json"}), 400

    data = request.get_json() or {}
    full_name = data.get("full_name", "")
    email = data.get("email", "")
    password = data.get("password", "")
    confirm_password = data.get("confirm_password", "")

    if password != confirm_password:
        return jsonify({"status": "error", "message": "Password and confirmation password do not match."}), 422

    ip_addr = get_client_ip(request)

    try:
        user_info = register_user(
            full_name=full_name,
            email=email,
            password=password,
            ip_address=ip_addr
        )
        return jsonify({
            "status": "success",
            "message": "Account registered successfully. You may now log in.",
            "data": user_info
        }), 201
    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 422
    except Exception as e:
        current_app.logger.error("Registration error: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to create account."}), 500


@auth_bp.route("/validate-password", methods=["POST"])
def check_password_strength():
    """Provides real-time password strength validation feedback without saving anything."""
    data = request.get_json() or {}
    pwd = data.get("password", "")
    is_strong, feedback = validate_password_strength(pwd)
    return jsonify({
        "status": "success",
        "data": {
            "is_strong": is_strong,
            "feedback": feedback
        }
    }), 200


@auth_bp.route("/login", methods=["POST"])
@limiter.limit(lambda: current_app.config.get("RATELIMIT_AUTH_LOGIN", "5/minute"))
def login():
    """Authenticates user, creates session, and issues HttpOnly session cookie."""
    if not request.is_json:
        return jsonify({"status": "error", "message": "Content-Type must be application/json"}), 400

    data = request.get_json() or {}
    email = data.get("email", "")
    password = data.get("password", "")
    ip_addr = get_client_ip(request)
    ua = request.headers.get("User-Agent", "")
    raw_device_cookie = request.cookies.get("idguard_device_id")

    try:
        auth_data = authenticate_user(
            email=email,
            password=password,
            ip_address=ip_addr,
            user_agent_str=ua,
            raw_device_id_cookie=raw_device_cookie
        )

        resp = make_response(jsonify({
            "status": "success",
            "message": "Authentication successful.",
            "data": {
                "user": auth_data["user"],
                "csrf_token": auth_data["raw_csrf_token"]
            }
        }), 200)

        set_auth_cookies(
            resp,
            auth_data["raw_session_token"],
            auth_data["raw_csrf_token"],
            auth_data.get("issued_device_id")
        )
        return resp

    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 401
    except Exception as e:
        current_app.logger.error("Login processing error: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Authentication service error."}), 500


@auth_bp.route("/logout", methods=["POST"])
@login_required
@csrf_protect
def logout():
    """Logs out by deleting the session in MySQL and clearing client cookies."""
    session_token = request.cookies.get(SESSION_COOKIE_NAME) or (
        request.headers.get("Authorization", "")[7:].strip()
    )
    terminate_session(session_token, g.current_user["id"])

    resp = make_response(jsonify({
        "status": "success",
        "message": "Logged out successfully."
    }), 200)
    clear_auth_cookies(resp)
    return resp


@auth_bp.route("/me", methods=["GET"])
@login_required
def get_current_user():
    """Returns the authenticated user's profile and active session state."""
    return jsonify({
        "status": "success",
        "data": {
            "user": {
                "id": g.current_user["id"],
                "email": g.current_user["email"],
                "full_name": g.current_user["full_name"],
                "role": g.current_user["role"],
                "mfa_enabled": g.current_user["mfa_enabled"],
                "created_at": g.current_user["created_at"],
                "last_login_at": g.current_user["last_login_at"]
            },
            "session_id": g.session_id
        }
    }), 200


@auth_bp.route("/profile", methods=["PUT"])
@login_required
@csrf_protect
def update_profile():
    """Updates user name and account preferences."""
    data = request.get_json() or {}
    full_name = data.get("full_name", "")
    preferences = data.get("preferences")

    try:
        res = update_user_profile(g.current_user["id"], full_name, preferences)
        return jsonify({
            "status": "success",
            "message": "Profile updated successfully.",
            "data": res
        }), 200
    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 422
    except Exception as e:
        current_app.logger.error("Profile update error: %s", e)
        return jsonify({"status": "error", "message": "Failed to update profile."}), 500


@auth_bp.route("/change-password", methods=["POST"])
@login_required
@csrf_protect
def change_password():
    """Verifies existing password and updates to a new Argon2id hashed password."""
    data = request.get_json() or {}
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    confirm_password = data.get("confirm_password", "")

    if new_password != confirm_password:
        return jsonify({"status": "error", "message": "New password and confirm password do not match."}), 422

    ip_addr = get_client_ip(request)

    try:
        change_user_password(
            user_id=g.current_user["id"],
            current_password=current_password,
            new_password=new_password,
            ip_address=ip_addr
        )
        # Invalidate other active sessions for security
        revoke_all_sessions(g.current_user["id"], current_session_id=g.session_id)
        
        return jsonify({
            "status": "success",
            "message": "Password changed successfully. Other active sessions have been invalidated."
        }), 200
    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 422
    except Exception as e:
        current_app.logger.error("Password change error: %s", e)
        return jsonify({"status": "error", "message": "Failed to update password."}), 500


@auth_bp.route("/sessions", methods=["GET"])
@login_required
def list_sessions():
    """Lists all active sessions for the user."""
    sessions = get_user_active_sessions(g.current_user["id"], current_session_id=g.session_id)
    return jsonify({
        "status": "success",
        "count": len(sessions),
        "data": sessions
    }), 200


@auth_bp.route("/sessions/revoke", methods=["POST"])
@login_required
@csrf_protect
def revoke_session():
    """Revokes a specific session by ID."""
    data = request.get_json() or {}
    target_session_id = data.get("session_id")

    if not target_session_id:
        return jsonify({"status": "error", "message": "Missing 'session_id'."}), 422

    try:
        target_id = int(target_session_id)
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid 'session_id'."}), 422

    # Prevent revoking current session via revoke endpoint (use logout instead)
    if target_id == g.session_id:
        return jsonify({"status": "error", "message": "Cannot revoke current session. Use logout instead."}), 400

    revoked = revoke_session_by_id(g.current_user["id"], target_id)
    if not revoked:
        return jsonify({"status": "error", "message": "Session not found or already expired."}), 404

    return jsonify({
        "status": "success",
        "message": "Session revoked successfully."
    }), 200


@auth_bp.route("/sessions/revoke-all", methods=["POST"])
@login_required
@csrf_protect
def revoke_all():
    """Revokes all other sessions except current."""
    count = revoke_all_sessions(g.current_user["id"], current_session_id=g.session_id)
    return jsonify({
        "status": "success",
        "message": f"Successfully revoked {count} other active session(s)."
    }), 200


@auth_bp.route("/audit-logs", methods=["GET"])
@login_required
def audit_logs():
    """Returns recent security audit logs for the user."""
    logs = get_user_audit_logs(g.current_user["id"], limit=20)
    return jsonify({
        "status": "success",
        "count": len(logs),
        "data": logs
    }), 200


@auth_bp.route("/admin/system-overview", methods=["GET"])
@admin_required
def admin_system_overview():
    """Privileged system metrics accessible strictly to administrative personnel."""
    return jsonify({
        "status": "success",
        "data": {
            "admin_access": True,
            "system_health": "nominal",
            "active_user": g.current_user["email"]
        }
    }), 200


