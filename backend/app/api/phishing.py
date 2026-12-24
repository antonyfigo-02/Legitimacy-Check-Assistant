"""
IDGuard Phishing Detection REST API Blueprint
Provides endpoints for executing real-time explainable phishing analysis,
retrieving scan history, and inspecting individual scan records.
"""
from flask import Blueprint, request, jsonify, current_app
from ..limiter import limiter
from ..services.phishing_service import scan_phishing
from ..services.phishing_repository import save_phishing_scan, get_recent_scans, get_scan_by_id
from ..utils.security import get_current_user_from_request, csrf_protect

phishing_bp = Blueprint("phishing", __name__, url_prefix="/v1/phishing")


@phishing_bp.route("/scan", methods=["POST"])
@csrf_protect
@limiter.limit(lambda: current_app.config.get("RATELIMIT_PHISHING_SCAN", "30/minute"))
def scan_endpoint():
    """
    Executes real-time explainable phishing detection for URLs, SMS, or Emails.
    Persists findings to MySQL. For authenticated sessions, user_id is derived
    strictly from the verified server-side session.
    """
    if not request.is_json:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "Content-Type must be application/json"
        }), 400

    payload = request.get_json() or {}
    input_type = payload.get("input_type", "").strip().lower()
    content = payload.get("content", "")

    # Security check: Derive user_id strictly from verified session
    current_user = get_current_user_from_request()
    user_id = current_user["id"] if current_user else None

    valid_types = {"url", "sms", "email", "qr_code"}
    if not input_type or input_type not in valid_types:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": f"Invalid or missing 'input_type'. Must be one of: {', '.join(sorted(valid_types))}"
        }), 422

    if not isinstance(content, str):
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "'content' field must be a string."
        }), 422

    # Length guard to prevent buffer exhaustion (max 10,000 characters)
    if len(content) > 10000:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "Input content exceeds the 10,000 character maximum limit."
        }), 413

    if not content.strip():
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "Input content cannot be empty."
        }), 422

    try:
        # Run explainable analysis
        result = scan_phishing(input_type=input_type, content=content)
        
        # Persist to database with verified user_id (never client-supplied)
        saved_record = save_phishing_scan(result, user_id=user_id)
        
        return jsonify({
            "status": "success",
            "message": "Phishing analysis completed successfully.",
            "data": saved_record
        }), 200

    except Exception as e:
        current_app.logger.error("Error during phishing scan processing: %s", str(e), exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Internal Server Error",
            "message": "Failed to complete security scan analysis."
        }), 500


@phishing_bp.route("/history", methods=["GET"])
def history_endpoint():
    """
    Retrieves chronological scan history from MySQL.
    Authenticated users only see their own scans.
    Unauthenticated sessions see anonymous/demo scans.
    """
    try:
        limit_param = request.args.get("limit", 15)
        try:
            limit = int(limit_param)
        except ValueError:
            limit = 15

        current_user = get_current_user_from_request()
        if current_user:
            # Strictly restrict to authenticated owner's scans
            scans = get_recent_scans(limit=limit, user_id=current_user["id"])
        else:
            # Anonymous users only see unassigned/public demo scans
            scans = get_recent_scans(limit=limit, user_id=None, anonymous_only=True)
        
        return jsonify({
            "status": "success",
            "count": len(scans),
            "data": scans
        }), 200

    except Exception as e:
        current_app.logger.error("Error retrieving scan history: %s", str(e), exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Internal Server Error",
            "message": "Failed to retrieve scan history from database."
        }), 500


@phishing_bp.route("/scans/<scan_id>", methods=["GET"])
def get_scan_endpoint(scan_id: str):
    """
    Retrieves a single scan record by its public scan_id.
    Prevents cross-user data leakage.
    """
    try:
        record = get_scan_by_id(scan_id)
        if not record:
            return jsonify({
                "status": "error",
                "error": "Not Found",
                "message": f"Scan with ID '{scan_id}' was not found."
            }), 404

        # Access control: If scan has an owner, verify requester is owner or admin
        owner_id = record.get("user_id")
        if owner_id is not None:
            current_user = get_current_user_from_request()
            if not current_user or (current_user["id"] != owner_id and current_user.get("role") != "admin"):
                return jsonify({
                    "status": "error",
                    "error": "Forbidden",
                    "message": "Access denied. You do not have permission to inspect this scan record."
                }), 403
            
        return jsonify({
            "status": "success",
            "data": record
        }), 200

    except Exception as e:
        current_app.logger.error("Error fetching scan by id: %s", str(e), exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Internal Server Error",
            "message": "Failed to retrieve scan record."
        }), 500

