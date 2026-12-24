"""
IDGuard Security Decorators & Authorization Utilities
Provides @login_required, @roles_required, and CSRF token protection
for secure session-based authentication without relying on frontend navigation checks.
"""
import hashlib
from functools import wraps
from flask import request, jsonify, g, current_app
from ..services.auth_service import get_user_from_session, hash_token


SESSION_COOKIE_NAME = "idguard_session"
CSRF_COOKIE_NAME = "idguard_csrf"


def get_client_ip(req) -> str:
    """Extracts client IP address safely, respecting reverse proxies if configured."""
    if req.headers.get("X-Forwarded-For"):
        return req.headers.get("X-Forwarded-For").split(",")[0].strip()
    return req.remote_addr or "127.0.0.1"


def get_current_user_from_request():
    """Reads session token from HttpOnly cookie and validates session."""
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_token:
        # Check Authorization Bearer header as fallback for testing/API clients
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            session_token = auth_header[7:].strip()
            
    if not session_token:
        return None

    return get_user_from_session(session_token)


def login_required(f):
    """Decorator requiring a valid active session cookie."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_data = get_current_user_from_request()
        if not user_data:
            # If client sent a session token that failed validation, record revoked/invalid reuse event
            token_present = request.cookies.get(SESSION_COOKIE_NAME) or (
                request.headers.get("Authorization", "")[7:].strip()
                if request.headers.get("Authorization", "").startswith("Bearer ")
                else None
            )
            if token_present:
                try:
                    from ..services.account_security_service import process_revoked_session_reuse
                    process_revoked_session_reuse(
                        user_id=None,
                        ip_address=get_client_ip(request),
                        user_agent_str=request.headers.get("User-Agent")
                    )
                except Exception:
                    pass

            return jsonify({
                "status": "error",
                "error": "Unauthorized",
                "message": "Authentication session required. Please log in."
            }), 401

        g.current_user = user_data
        g.session_id = user_data["session_id"]
        return f(*args, **kwargs)
    return decorated_function


def csrf_protect(f):
    """
    Validates CSRF token header on state-changing HTTP methods
    (POST, PUT, PATCH, DELETE) for cookie-authenticated sessions.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            # If request carries session cookie, enforce CSRF header
            session_token = request.cookies.get(SESSION_COOKIE_NAME)
            if session_token:
                csrf_token = request.headers.get("X-CSRF-Token")
                if not csrf_token:
                    return jsonify({
                        "status": "error",
                        "error": "CSRF Validation Failed",
                        "message": "Missing required 'X-CSRF-Token' header."
                    }), 403

                # Compare hash
                csrf_hash = hash_token(csrf_token)
                # Ensure current_user is populated
                if not hasattr(g, "current_user") or not g.current_user:
                    user_data = get_user_from_session(session_token)
                    if not user_data:
                        return jsonify({
                            "status": "error",
                            "error": "Unauthorized",
                            "message": "Invalid session."
                        }), 401
                    g.current_user = user_data

                expected_hash = g.current_user.get("csrf_token_hash")
                if not expected_hash or csrf_hash != expected_hash:
                    return jsonify({
                        "status": "error",
                        "error": "CSRF Validation Failed",
                        "message": "Invalid CSRF security token."
                    }), 403

        return f(*args, **kwargs)
    return decorated_function


def roles_required(*roles):
    """Decorator requiring the authenticated user to hold one of the specified roles."""
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            user_role = g.current_user.get("role", "user")
            if user_role not in roles:
                try:
                    from ..services.account_security_service import process_authz_failure
                    process_authz_failure(
                        user_id=g.current_user["id"],
                        required_role=",".join(roles),
                        attempted_action=request.path,
                        ip_address=get_client_ip(request),
                        user_agent_str=request.headers.get("User-Agent")
                    )
                except Exception:
                    pass
                return jsonify({
                    "status": "error",
                    "error": "Forbidden",
                    "message": f"Access denied. Requires one of roles: {', '.join(roles)}"
                }), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def admin_required(f):
    """Convenience decorator requiring the 'admin' role."""
    return roles_required("admin")(f)

