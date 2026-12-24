"""
IDGuard Secure Evidence Centre REST API Blueprint (Module 11 - Part B)
Provides authenticated endpoints for evidence vault management, integrity verification, and safe downloads.
"""
from flask import Blueprint, request, jsonify, g, send_file, current_app
from ..utils.security import login_required, csrf_protect
from ..services.evidence_service import EvidenceService

evidence_bp = Blueprint("evidence", __name__, url_prefix="/v1/evidence")
_evidence_service = EvidenceService()


@evidence_bp.route("", methods=["GET"])
@evidence_bp.route("/", methods=["GET"])
@login_required
def list_evidence():
    """Lists evidence records with filtering and pagination."""
    user_id = g.current_user["id"]
    try:
        source_module = request.args.get("module")
        evidence_origin = request.args.get("origin")
        incident_id_str = request.args.get("incident_id")
        search = request.args.get("search")
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", 25))

        incident_id = int(incident_id_str) if incident_id_str and incident_id_str.isdigit() else None

        res = _evidence_service.list_evidence(
            user_id=user_id,
            source_module=source_module,
            evidence_origin=evidence_origin,
            incident_id=incident_id,
            search=search,
            page=page,
            page_size=page_size
        )
        return jsonify({"status": "success", "data": res}), 200
    except Exception as e:
        current_app.logger.error("Error listing evidence: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to list evidence."}), 500


@evidence_bp.route("/<evidence_id>", methods=["GET"])
@login_required
def get_evidence_detail(evidence_id):
    """Retrieves an evidence record and logs access."""
    user_id = g.current_user["id"]
    try:
        rec = _evidence_service.get_evidence(evidence_id, user_id)
        if not rec:
            return jsonify({"status": "error", "message": "Evidence record not found."}), 404
        return jsonify({"status": "success", "data": rec}), 200
    except Exception as e:
        current_app.logger.error("Error getting evidence: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve evidence."}), 500


@evidence_bp.route("/sync", methods=["POST"])
@login_required
@csrf_protect
def sync_module_evidence():
    """Captures and registers high-value forensic evidence from all detection modules into the vault."""
    user_id = g.current_user["id"]
    try:
        captured = _evidence_service.synchronize_module_evidence(user_id)
        return jsonify({
            "status": "success",
            "data": {
                "captured_count": len(captured),
                "evidence_items": captured
            },
            "message": f"Successfully registered {len(captured)} evidence items in vault."
        }), 200
    except Exception as e:
        current_app.logger.error("Error synchronizing module evidence: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to synchronize evidence."}), 500


@evidence_bp.route("/<evidence_id>/verify", methods=["POST"])
@login_required
@csrf_protect
def verify_evidence_endpoint(evidence_id):
    """
    Computes SHA-256 checksum of physical file on disk and verifies against registered record.
    Logs audit outcome and returns verification status.
    """
    user_id = g.current_user["id"]
    try:
        is_intact, outcome, updated_rec = _evidence_service.verify_integrity(evidence_id, user_id)
        if not updated_rec:
            return jsonify({"status": "error", "message": "Evidence record not found."}), 404

        return jsonify({
            "status": "success",
            "data": {
                "is_intact": is_intact,
                "integrity_outcome": outcome,
                "sha256_checksum": updated_rec["sha256_checksum"],
                "last_verified_at": updated_rec["last_integrity_check_at"],
                "evidence": updated_rec
            },
            "message": f"Integrity check completed: {outcome}."
        }), 200
    except Exception as e:
        current_app.logger.error("Error verifying evidence integrity: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to verify evidence integrity."}), 500


@evidence_bp.route("/<evidence_id>/download", methods=["GET"])
@login_required
def download_evidence_file(evidence_id):
    """
    Safely exports an evidence payload from private vault storage.
    Enforces authentication, ownership checks, path traversal guards, and pre-export integrity verification.
    """
    user_id = g.current_user["id"]
    ip_address = request.remote_addr
    user_agent = request.headers.get("User-Agent")

    try:
        file_path, filename, mime_type, err = _evidence_service.get_file_for_download(
            evidence_id_or_pk=evidence_id,
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent
        )
        if err:
            return jsonify({"status": "error", "message": err}), 404

        return send_file(
            file_path,
            as_attachment=True,
            download_name=filename,
            mimetype=mime_type
        )
    except Exception as e:
        current_app.logger.error("Error downloading evidence: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to download evidence."}), 500


@evidence_bp.route("/<evidence_id>", methods=["DELETE"])
@login_required
@csrf_protect
def delete_evidence_endpoint(evidence_id):
    """
    Soft-deletes an evidence item.
    Guarded: rejected if actively linked to an ongoing investigation.
    """
    user_id = g.current_user["id"]
    try:
        success, msg = _evidence_service.delete_evidence(evidence_id, user_id)
        if not success:
            return jsonify({"status": "error", "message": msg}), 409

        return jsonify({"status": "success", "message": msg}), 200
    except Exception as e:
        current_app.logger.error("Error deleting evidence: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to delete evidence."}), 500

