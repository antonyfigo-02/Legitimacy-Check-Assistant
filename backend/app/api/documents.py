"""
IDGuard Document Verification REST API Blueprint (Module 01)
Provides authenticated endpoints for uploading identity and supporting documents,
executing OCR and image forensics, retrieving verification dossiers, and downloading evidence reports.
"""
from flask import Blueprint, request, jsonify, make_response, current_app, g
from ..services.document_service import (
    verify_document_content,
    generate_document_evidence_report,
    check_tesseract_availability,
    DOCUMENT_PROFILES
)
from ..services.document_repository import (
    save_document_verification,
    get_user_document_verifications,
    get_document_verification_by_id
)
from ..services.auth_service import record_audit_log
from ..utils.security import login_required, csrf_protect, get_client_ip

documents_bp = Blueprint("documents", __name__, url_prefix="/v1/documents")


@documents_bp.route("/profiles", methods=["GET"])
def get_profiles():
    """Returns available document verification profiles and supported document types."""
    return jsonify({
        "status": "success",
        "data": DOCUMENT_PROFILES
    }), 200


@documents_bp.route("/ocr-status", methods=["GET"])
def get_ocr_engine_status():
    """Returns the operational status of the local Tesseract OCR engine and Windows setup instructions."""
    status_info = check_tesseract_availability()
    return jsonify({
        "status": "success",
        "data": status_info
    }), 200


@documents_bp.route("/verify", methods=["POST"])
@login_required
@csrf_protect
def verify_document_endpoint():
    """
    Accepts multipart/form-data upload of an identity, educational, or supporting document.
    Executes secure validation, OCR field extraction, consistency analysis, and forensic checks.
    """
    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "Missing required 'file' field in multipart form data."
        }), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "No file selected for verification."
        }), 400

    profile = request.form.get("verification_profile", "identity").strip().lower()
    doc_type = request.form.get("document_type", "passport").strip().lower()

    if profile not in DOCUMENT_PROFILES:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": f"Invalid verification profile '{profile}'. Must be one of: {', '.join(DOCUMENT_PROFILES.keys())}."
        }), 422

    try:
        file_bytes = file.read()
        res = verify_document_content(
            file_bytes=file_bytes,
            original_filename=file.filename,
            verification_profile=profile,
            document_type=doc_type
        )

        # Persist verification results to MySQL
        user_id = g.current_user["id"]
        record_id = save_document_verification(user_id, res)
        res["id"] = record_id

        # Record immutable audit log entry without sensitive personal data
        ip_addr = get_client_ip(request)
        record_audit_log(
            user_id=user_id,
            action="DOCUMENT_VERIFIED",
            resource_type="document_verification",
            resource_id=record_id,
            ip_address=ip_addr,
            details={
                "sha256": res["file_sha256"],
                "profile": profile,
                "document_type": res["document_type"],
                "authenticity_status": res["authenticity_status"],
                "risk_level": res["risk_level"]
            }
        )

        return jsonify({
            "status": "success",
            "message": "Document verification analysis completed.",
            "data": res
        }), 201

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 422
    except Exception as e:
        current_app.logger.error("Document verification error: %s", e, exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Processing Error",
            "message": "Failed to complete document verification analysis."
        }), 500


@documents_bp.route("/history", methods=["GET"])
@login_required
def get_history_endpoint():
    """Retrieves chronological verification records belonging to the authenticated user."""
    limit = request.args.get("limit", 20)
    try:
        limit_int = int(limit)
    except ValueError:
        limit_int = 20

    records = get_user_document_verifications(g.current_user["id"], limit=limit_int)
    return jsonify({
        "status": "success",
        "count": len(records),
        "data": records
    }), 200


@documents_bp.route("/<int:verification_id>", methods=["GET"])
@login_required
def get_verification_dossier(verification_id: int):
    """Retrieves full verification results for a specific dossier with ownership enforcement."""
    record = get_document_verification_by_id(g.current_user["id"], verification_id)
    if not record:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": f"Document verification record #{verification_id} not found."
        }), 404

    if record.get("forbidden"):
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": "Access denied. You do not have permission to view this document verification dossier."
        }), 403

    return jsonify({
        "status": "success",
        "data": record
    }), 200


@documents_bp.route("/<int:verification_id>/report", methods=["GET"])
@login_required
def download_verification_report(verification_id: int):
    """Generates and downloads a signed forensic evidence report for the verification record."""
    record = get_document_verification_by_id(g.current_user["id"], verification_id)
    if not record:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": f"Document verification record #{verification_id} not found."
        }), 404

    if record.get("forbidden"):
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": "Access denied. You cannot export evidence reports for dossiers you do not own."
        }), 403

    report_content = generate_document_evidence_report(record)
    response = make_response(report_content)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=IDGuard-Document-Report-{verification_id}.txt"
    return response

