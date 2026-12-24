"""
IDGuard Identity Exposure & Breach Intelligence API Blueprint (Module 05).
Provides authenticated RESTful endpoints for managing monitored digital identities,
verifying ownership, scanning breach intelligence repositories, remediating exposures,
and reporting impersonations.
"""
import logging
from flask import Blueprint, request, jsonify, g

from ..services.identity_service import (
    register_monitored_identity,
    verify_identity_ownership,
    scan_monitored_identity,
    get_identity_exposure_overview,
    update_remediation_status,
    submit_impersonation_report
)
from ..services.identity_provider_adapter import get_breach_provider
from ..services import identity_repository as repo
from ..services.auth_service import record_audit_log
from ..utils.security import login_required, csrf_protect, get_client_ip

logger = logging.getLogger(__name__)

identity_bp = Blueprint("identity", __name__, url_prefix="/v1/identity")


# ------------------------------------------------------------------------------
# 1. Diagnostic / Provider Status
# ------------------------------------------------------------------------------

@identity_bp.route("/status", methods=["GET"])
def get_provider_status():
    """
    Returns the active breach intelligence provider status, runtime operational mode,
    and synthetic demonstration indicators.
    """
    provider = get_breach_provider()
    status = provider.get_provider_status()
    return jsonify({
        "status": "success",
        "data": status
    }), 200


# ------------------------------------------------------------------------------
# 2. Identity Monitoring Profile Management
# ------------------------------------------------------------------------------

@identity_bp.route("/overview", methods=["GET"])
@login_required
def get_overview():
    """Returns composite overview of user's monitored identities and overall risk."""
    user_id = g.current_user["id"]
    overview = get_identity_exposure_overview(user_id)
    return jsonify({
        "status": "success",
        "data": overview
    }), 200


@identity_bp.route("/monitored", methods=["GET"])
@login_required
def list_monitored():
    """Lists all active monitored identities for the authenticated user."""
    user_id = g.current_user["id"]
    identities = repo.list_user_monitored_identities(user_id)
    return jsonify({
        "status": "success",
        "data": identities
    }), 200


@identity_bp.route("/monitored", methods=["POST"])
@login_required
@csrf_protect
def add_monitored_identity():
    """
    Registers a new monitored identity (email, domain, or phone).
    Requires explicit user consent.
    Generates a verification challenge token.
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}

    asset_type = data.get("asset_type", "").strip().lower()
    asset_value = data.get("asset_value", "").strip()
    label = data.get("label", "").strip() or None
    consent = bool(data.get("consent", False))

    if not asset_type or not asset_value:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "Both asset_type and asset_value are required."
        }), 400

    try:
        created = register_monitored_identity(
            user_id=user_id,
            asset_type=asset_type,
            asset_value=asset_value,
            label=label,
            consent=consent
        )

        record_audit_log(
            user_id,
            "IDENTITY_MONITORED_ADDED",
            "monitored_identity",
            resource_id=created.get("id"),
            ip_address=get_client_ip(request),
            details={"masked_value": created.get("masked_value"), "asset_type": asset_type}
        )

        return jsonify({
            "status": "success",
            "message": "Identity registered. Please complete ownership verification to enable scans.",
            "data": created
        }), 201

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error registering monitored identity: {str(e)}")
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to register identity indicator."
        }), 500


@identity_bp.route("/monitored/<int:identity_id>/verify", methods=["POST"])
@login_required
@csrf_protect
def verify_identity(identity_id: int):
    """
    Verifies ownership of the monitored identity using the challenge token or DNS TXT value.
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    token = data.get("verification_token", "").strip()

    if not token:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "Verification token is required."
        }), 400

    try:
        verified = verify_identity_ownership(
            identity_id=identity_id,
            user_id=user_id,
            verification_token=token
        )

        record_audit_log(
            user_id,
            "IDENTITY_VERIFIED",
            "monitored_identity",
            resource_id=identity_id,
            ip_address=get_client_ip(request),
            details={"status": "verified"}
        )

        return jsonify({
            "status": "success",
            "message": "Identity ownership verified successfully. Exposure scanning is now active.",
            "data": verified
        }), 200

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Verification Failed",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error verifying identity: {str(e)}")
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to verify identity ownership."
        }), 500


@identity_bp.route("/monitored/<int:identity_id>/scan", methods=["POST"])
@login_required
@csrf_protect
def scan_identity(identity_id: int):
    """
    Triggers an exposure scan against breach intelligence repositories.
    Strictly prohibits scanning unverified identities.
    """
    user_id = g.current_user["id"]

    try:
        scan_result = scan_monitored_identity(identity_id=identity_id, user_id=user_id)

        record_audit_log(
            user_id,
            "IDENTITY_SCANNED",
            "monitored_identity",
            resource_id=identity_id,
            ip_address=get_client_ip(request),
            details={"exposures_count": scan_result["exposures_count"]}
        )

        return jsonify({
            "status": "success",
            "message": f"Scan completed. {scan_result['exposures_count']} historical breach records evaluated.",
            "data": scan_result
        }), 200

    except PermissionError as e:
        return jsonify({
            "status": "error",
            "error": "Forbidden",
            "message": str(e)
        }), 403
    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": str(e)
        }), 404
    except Exception as e:
        logger.error(f"Error scanning identity: {str(e)}")
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to complete identity breach scan."
        }), 500


@identity_bp.route("/monitored/<int:identity_id>", methods=["DELETE"])
@login_required
@csrf_protect
def delete_monitored_identity(identity_id: int):
    """
    Removes a monitored identity and associated breach records (Right to Erasure).
    """
    user_id = g.current_user["id"]
    success = repo.soft_delete_monitored_identity(identity_id=identity_id, user_id=user_id)

    if not success:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": "Monitored identity not found or access denied."
        }), 404

    record_audit_log(
        user_id,
        "IDENTITY_MONITORED_DELETED",
        "monitored_identity",
        resource_id=identity_id,
        ip_address=get_client_ip(request),
        details={"right_to_erasure": True}
    )

    return jsonify({
        "status": "success",
        "message": "Monitored identity and linked exposures successfully removed."
    }), 200


# ------------------------------------------------------------------------------
# 3. Breach Exposure & Remediation Endpoints
# ------------------------------------------------------------------------------

@identity_bp.route("/exposures", methods=["GET"])
@login_required
def list_exposures():
    """Lists breach exposures for the user with optional identity and remediation filtering."""
    user_id = g.current_user["id"]
    identity_id = request.args.get("monitored_identity_id", type=int)
    remediation_status = request.args.get("remediation_status", type=str)

    records = repo.list_breach_records_for_user(
        user_id=user_id,
        monitored_identity_id=identity_id,
        remediation_status=remediation_status
    )
    return jsonify({
        "status": "success",
        "data": records
    }), 200


@identity_bp.route("/exposures/<exposure_id>", methods=["GET"])
@login_required
def get_exposure(exposure_id: str):
    """Fetches details for a single breach exposure."""
    user_id = g.current_user["id"]
    record = repo.get_breach_record_by_id(exposure_id_or_pk=exposure_id, user_id=user_id)

    if not record:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": "Breach exposure record not found or access denied."
        }), 404

    return jsonify({
        "status": "success",
        "data": record
    }), 200


@identity_bp.route("/exposures/<exposure_id>", methods=["PATCH"])
@login_required
@csrf_protect
def update_exposure(exposure_id: str):
    """
    Updates remediation status on a breach finding ('unresolved', 'in_progress', 'resolved', 'ignored').
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    new_status = data.get("remediation_status", "").strip()
    notes = data.get("remediation_notes", "").strip() or None

    if not new_status:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": "remediation_status is required."
        }), 400

    try:
        updated = update_remediation_status(
            exposure_id_or_pk=exposure_id,
            user_id=user_id,
            remediation_status=new_status,
            notes=notes
        )

        record_audit_log(
            user_id,
            "IDENTITY_EXPOSURE_REMEDIATED",
            "identity_breach_record",
            resource_id=updated.get("id"),
            ip_address=get_client_ip(request),
            details={"remediation_status": new_status, "exposure_id": exposure_id}
        )

        return jsonify({
            "status": "success",
            "message": f"Remediation status updated to '{new_status}'.",
            "data": updated
        }), 200

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error updating remediation status: {str(e)}")
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to update remediation status."
        }), 500


# ------------------------------------------------------------------------------
# 4. Impersonation Reporting Endpoints
# ------------------------------------------------------------------------------

@identity_bp.route("/impersonations", methods=["POST"])
@login_required
@csrf_protect
def report_impersonation():
    """
    Submits a reported identity impersonation incident (e.g. fake LinkedIn profile, spoof domain).
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}

    platform = data.get("target_platform", "").strip()
    handle_or_url = data.get("impersonator_handle_url", "").strip()
    notes = data.get("evidence_notes", "").strip()
    identity_id = data.get("monitored_identity_id")

    try:
        report = submit_impersonation_report(
            user_id=user_id,
            target_platform=platform,
            impersonator_handle_url=handle_or_url,
            evidence_notes=notes,
            monitored_identity_id=int(identity_id) if identity_id else None
        )

        record_audit_log(
            user_id,
            "IDENTITY_IMPERSONATION_REPORTED",
            "impersonation_report",
            resource_id=report["id"],
            ip_address=get_client_ip(request),
            details={"report_id": report["report_id"], "platform": platform}
        )

        return jsonify({
            "status": "success",
            "message": "Impersonation incident submitted for investigation.",
            "data": report
        }), 201

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error reporting impersonation: {str(e)}")
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to submit impersonation report."
        }), 500


@identity_bp.route("/impersonations", methods=["GET"])
@login_required
def list_impersonations():
    """Lists all impersonation reports submitted by the user."""
    user_id = g.current_user["id"]
    reports = repo.list_user_impersonation_reports(user_id)
    return jsonify({
        "status": "success",
        "data": reports
    }), 200
