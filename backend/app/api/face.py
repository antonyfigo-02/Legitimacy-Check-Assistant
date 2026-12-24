"""
IDGuard Face Verification API Blueprint
Provides RESTful endpoints for 1:1 facial biometric comparison, consent auditing,
quality assessment, and verification history management.
"""
from flask import Blueprint, request, jsonify, g, current_app

from ..services.face_service import (
    verify_face_biometrics,
    check_face_model_status
)
from ..services.face_repository import (
    save_face_verification,
    get_user_face_verifications,
    get_face_verification_by_id,
    soft_delete_face_verification
)
from ..services.auth_service import record_audit_log
from ..utils.security import login_required, csrf_protect, get_client_ip

face_bp = Blueprint("face", __name__, url_prefix="/v1/face")


@face_bp.route("/model-status", methods=["GET"])
def get_model_status():
    """
    Public diagnostic endpoint returning status, version, licensing,
    provenance, and device backend configuration for face models.
    """
    status = check_face_model_status()
    return jsonify({
        "status": "success",
        "data": status
    }), 200


@face_bp.route("/verify", methods=["POST"])
@login_required
@csrf_protect
def verify_faces():
    """
    1:1 Facial Biometric Verification Endpoint.
    Ingests Document Portrait and User Selfie images via multipart/form-data.
    Requires explicit user consent and CSRF token.
    """
    # 1. Validate Consent Parameter
    raw_consent = request.form.get("has_consent", "").strip().lower()
    has_consent = raw_consent in ("true", "1", "yes")

    if not has_consent:
        return jsonify({
            "status": "error",
            "error": "Consent Required",
            "message": "Explicit user consent is mandatory for biometric facial comparison. Processing was aborted."
        }), 400

    consent_purpose = request.form.get("consent_purpose", "1:1 biometric identity comparison for credential verification").strip()

    # 2. Extract Document Portrait and Selfie files
    doc_file = request.files.get("doc_portrait") or request.files.get("document_portrait")
    selfie_file = request.files.get("selfie") or request.files.get("selfie_image")

    if not doc_file or not selfie_file:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "Both 'document_portrait' and 'selfie_image' files must be provided in the multipart request."
        }), 400

    if not doc_file.filename:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "Document portrait file is missing or invalid."
        }), 400

    if not selfie_file.filename:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "Selfie image file is missing or invalid."
        }), 400

    doc_bytes = doc_file.read()
    selfie_bytes = selfie_file.read()

    doc_verification_id = request.form.get("document_verification_id")
    doc_ver_id_int = int(doc_verification_id) if (doc_verification_id and doc_verification_id.isdigit()) else None

    try:
        # 3. Execute Core Verification Pipeline
        result = verify_face_biometrics(
            doc_portrait_bytes=doc_bytes,
            doc_portrait_filename=doc_file.filename,
            selfie_bytes=selfie_bytes,
            selfie_filename=selfie_file.filename,
            has_consent=has_consent,
            consent_purpose=consent_purpose
        )
        if doc_ver_id_int:
            result["document_verification_id"] = doc_ver_id_int

        # 4. Transactional Database Persistence
        user_id = g.current_user["id"]
        record_id = save_face_verification(user_id, result)
        result["id"] = record_id

        # 5. Audit Logging (Zero Biometric Data Logged)
        ip_addr = get_client_ip(request)
        record_audit_log(
            user_id=user_id,
            action="FACE_VERIFIED",
            resource_type="face_verification",
            resource_id=record_id,
            ip_address=ip_addr,
            details={
                "decision_outcome": result["decision_outcome"],
                "similarity_score": result["similarity_score"],
                "consent_reference": result["consent"]["reference"],
                "has_user_consent": True
            }
        )

        return jsonify({
            "status": "success",
            "message": "Biometric face verification completed.",
            "data": result
        }), 201

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 422
    except RuntimeError as e:
        return jsonify({
            "status": "error",
            "error": "Service Unavailable",
            "message": str(e)
        }), 503
    except Exception as e:
        current_app.logger.error("Face verification unexpected error: %s", e, exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Internal Server Error",
            "message": "An error occurred during biometric facial analysis."
        }), 500


@face_bp.route("/history", methods=["GET"])
@login_required
def get_history():
    """
    Retrieves chronological facial verification dossiers for the authenticated user.
    """
    user_id = g.current_user["id"]
    limit_str = request.args.get("limit", "20")
    try:
        limit = int(limit_str)
    except ValueError:
        limit = 20

    records = get_user_face_verifications(user_id, limit=limit)
    return jsonify({
        "status": "success",
        "data": records
    }), 200


@face_bp.route("/<int:verification_id>", methods=["GET"])
@login_required
def get_verification_by_id(verification_id: int):
    """
    Retrieves a single face verification dossier, enforcing user ownership.
    """
    user_id = g.current_user["id"]
    record = get_face_verification_by_id(user_id, verification_id)

    if record is None:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": f"Face verification record #{verification_id} not found."
        }), 404

    if record.get("forbidden"):
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": "Access denied: record does not belong to your account."
        }), 403

    return jsonify({
        "status": "success",
        "data": record
    }), 200


@face_bp.route("/<int:verification_id>", methods=["DELETE"])
@login_required
@csrf_protect
def delete_verification(verification_id: int):
    """
    Soft-deletes a verification record to fulfill biometric right-to-erasure / consent withdrawal.
    """
    user_id = g.current_user["id"]
    try:
        success = soft_delete_face_verification(user_id, verification_id)
        if not success:
            return jsonify({
                "status": "error",
                "error": "Not Found",
                "message": f"Record #{verification_id} not found."
            }), 404

        record_audit_log(
            user_id=user_id,
            action="FACE_VERIFICATION_DELETED",
            resource_type="face_verification",
            resource_id=verification_id,
            ip_address=get_client_ip(request),
            details={"consent_withdrawn": True}
        )

        return jsonify({
            "status": "success",
            "message": f"Biometric verification dossier #{verification_id} deleted."
        }), 200
    except PermissionError:
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": "Access denied."
        }), 403
