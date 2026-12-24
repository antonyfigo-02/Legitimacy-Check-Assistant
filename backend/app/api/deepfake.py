"""
IDGuard Deepfake & Synthetic Media Forensic API Blueprint (Module 03).
Provides authenticated RESTful endpoints for image and video deepfake detection,
forensic indicator extraction, evidence reporting, and history management.
"""
from pathlib import Path
from flask import Blueprint, request, jsonify, g, current_app, make_response

from ..services.deepfake_service import (
    analyze_image_deepfake,
    analyze_video_deepfake,
    check_deepfake_model_status,
    generate_deepfake_evidence_report
)
from ..services.deepfake_repository import (
    save_deepfake_analysis,
    get_user_deepfake_analyses,
    get_deepfake_analysis_by_id,
    soft_delete_deepfake_analysis
)
from ..services.auth_service import record_audit_log
from ..utils.security import login_required, csrf_protect, get_client_ip
from ..config import Config

deepfake_bp = Blueprint("deepfake", __name__, url_prefix="/v1/deepfake")


@deepfake_bp.route("/model-status", methods=["GET"])
def get_model_status():
    """
    Public diagnostic endpoint returning status, version, licensing,
    provenance, and runtime configuration for deepfake models and forensic analyzers.
    """
    status = check_deepfake_model_status()
    return jsonify({
        "status": "success",
        "data": status
    }), 200


@deepfake_bp.route("/evaluation", methods=["GET"])
@login_required
def get_evaluation_audit():
    """
    Runs or returns the reproducible model evaluation audit across tuning/evaluation sets,
    measuring precision, recall, F1, FPR, FNR, confusion matrix, and robustness variations.
    """
    from ..services.deepfake_evaluation import run_full_deepfake_audit_evaluation
    audit_report = run_full_deepfake_audit_evaluation()
    return jsonify({
        "status": "success",
        "data": audit_report
    }), 200


@deepfake_bp.route("/analyze", methods=["POST"])
@login_required
@csrf_protect
def analyze_media():
    """
    Deepfake & Synthetic Media Forensic Analysis Endpoint.
    Ingests an image (JPG, PNG, WebP) or video (MP4) via multipart/form-data.
    """
    uploaded_file = request.files.get("media_file") or request.files.get("file")

    if not uploaded_file or not uploaded_file.filename:
        return jsonify({
            "status": "error",
            "error": "Bad Request",
            "message": "A media file ('media_file' or 'file') is required in the multipart request."
        }), 400

    filename = uploaded_file.filename
    ext = Path(filename).suffix.lower()

    try:
        file_bytes = uploaded_file.read()

        if ext in {".jpg", ".jpeg", ".png", ".webp"}:
            result = analyze_image_deepfake(file_bytes, filename)
        elif ext == ".mp4":
            temp_dir = Path(Config.DEEPFAKE_TEMP_STORAGE_DIR)
            result = analyze_video_deepfake(file_bytes, filename, temp_dir)
        else:
            return jsonify({
                "status": "error",
                "error": "Unsupported Media Format",
                "message": f"Unsupported format '{ext}' for file '{filename}'. Supported: JPG, JPEG, PNG, WebP, MP4."
            }), 422

        # Save to database
        user_id = g.current_user["id"]
        record_id = save_deepfake_analysis(user_id, result)
        result["id"] = record_id

        # Audit logging (Zero raw media logged)
        ip_addr = get_client_ip(request)
        record_audit_log(
            user_id=user_id,
            action="DEEPFAKE_ANALYZED",
            resource_type="deepfake_analysis",
            resource_id=record_id,
            ip_address=ip_addr,
            details={
                "analysis_id": result["analysis_id"],
                "media_type": result["media_type"],
                "risk_classification": result["risk_classification"],
                "manipulation_score": result["manipulation_score"],
                "file_sha256": result["file_sha256"]
            }
        )

        return jsonify({
            "status": "success",
            "message": f"Deepfake {result['media_type']} analysis completed.",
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
        current_app.logger.error("Deepfake analysis unexpected error: %s", e, exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Internal Server Error",
            "message": "An error occurred during deepfake media analysis."
        }), 500


@deepfake_bp.route("/history", methods=["GET"])
@login_required
def get_history():
    """
    Retrieves chronological deepfake analyses for the authenticated user.
    """
    user_id = g.current_user["id"]
    limit_str = request.args.get("limit", "20")
    try:
        limit = int(limit_str)
    except ValueError:
        limit = 20

    records = get_user_deepfake_analyses(user_id, limit=limit)
    return jsonify({
        "status": "success",
        "data": records
    }), 200


@deepfake_bp.route("/<target_id>", methods=["GET"])
@login_required
def get_analysis_by_id(target_id: str):
    """
    Retrieves a single deepfake analysis dossier, enforcing user ownership.
    """
    user_id = g.current_user["id"]
    record = get_deepfake_analysis_by_id(user_id, target_id)

    if record is None:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": f"Deepfake analysis dossier #{target_id} not found."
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


@deepfake_bp.route("/<target_id>/report", methods=["GET"])
@login_required
def download_evidence_report(target_id: str):
    """
    Generates and downloads a signed forensic evidence report dossier for deepfake analysis.
    """
    user_id = g.current_user["id"]
    record = get_deepfake_analysis_by_id(user_id, target_id)

    if record is None:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": f"Deepfake analysis dossier #{target_id} not found."
        }), 404

    if record.get("forbidden"):
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": "Access denied: record does not belong to your account."
        }), 403

    report_text = generate_deepfake_evidence_report(record)
    response = make_response(report_text)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=IDGuard-Deepfake-Report-{target_id}.txt"
    return response, 200


@deepfake_bp.route("/<target_id>", methods=["DELETE"])
@login_required
@csrf_protect
def delete_analysis(target_id: str):
    """
    Soft-deletes a deepfake analysis dossier (Right to Erasure).
    """
    user_id = g.current_user["id"]
    try:
        success = soft_delete_deepfake_analysis(user_id, target_id)
        if not success:
            return jsonify({
                "status": "error",
                "error": "Not Found",
                "message": f"Deepfake analysis dossier #{target_id} not found."
            }), 404

        ip_addr = get_client_ip(request)
        record_audit_log(
            user_id=user_id,
            action="DEEPFAKE_DELETED",
            resource_type="deepfake_analysis",
            resource_id=int(target_id) if target_id.isdigit() else None,
            ip_address=ip_addr,
            details={"target_id": target_id}
        )

        return jsonify({
            "status": "success",
            "message": f"Deepfake analysis dossier #{target_id} deleted."
        }), 200

    except PermissionError as e:
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": str(e)
        }), 403

