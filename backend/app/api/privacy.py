"""
Privacy Protection REST API Blueprint (Module 08)
Provides authenticated endpoints for personal privacy profiles, data broker discovery,
explainable privacy exposure assessments, automated removal requests, statutory personal
data rights requests (DPDP Act 2023, GDPR, CCPA), and interactive consent management.
"""
import logging
from flask import Blueprint, request, jsonify, g, Response

from app.utils.security import login_required, csrf_protect
from app.services import privacy_service as service
from app.services import privacy_repository as repo

logger = logging.getLogger(__name__)

privacy_bp = Blueprint("privacy", __name__, url_prefix="/v1/privacy")


# ------------------------------------------------------------------------------
# 1. Overview & Provider Diagnostics
# ------------------------------------------------------------------------------

@privacy_bp.route("/overview", methods=["GET"])
@login_required
def get_privacy_overview():
    """Returns aggregated privacy metrics, active profile indicator, and removal stats."""
    user_id = g.current_user["id"]
    try:
        data = repo.get_privacy_overview_metrics(user_id)
        return jsonify({
            "status": "success",
            "message": "Privacy overview retrieved successfully.",
            "data": data
        }), 200
    except Exception as e:
        logger.error(f"Error fetching privacy overview for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error fetching privacy overview.",
            "code": "OVERVIEW_FETCH_FAILED"
        }), 500


@privacy_bp.route("/providers", methods=["GET"])
@login_required
def get_privacy_providers():
    """Returns operational status and active mode of configured privacy intelligence providers."""
    try:
        status_info = service.get_privacy_providers_status()
        return jsonify({
            "status": "success",
            "message": "Privacy intelligence providers retrieved.",
            "data": status_info
        }), 200
    except Exception as e:
        logger.error(f"Error fetching privacy providers: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve provider status.",
            "code": "PROVIDERS_FETCH_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 2. Personal Privacy Profile
# ------------------------------------------------------------------------------

@privacy_bp.route("/profile", methods=["GET"])
@login_required
def get_privacy_profile():
    """Retrieves authenticated user's personal privacy profile with masked values."""
    user_id = g.current_user["id"]
    try:
        profile = service.get_user_privacy_profile(user_id)
        if not profile:
            return jsonify({
                "status": "success",
                "message": "No privacy profile configured yet.",
                "data": None
            }), 200

        return jsonify({
            "status": "success",
            "message": "Privacy profile retrieved successfully.",
            "data": profile
        }), 200
    except Exception as e:
        logger.error(f"Error fetching privacy profile for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error fetching privacy profile.",
            "code": "PROFILE_FETCH_FAILED"
        }), 500


@privacy_bp.route("/profile", methods=["POST", "PUT"])
@login_required
@csrf_protect
def save_privacy_profile():
    """Creates or updates authenticated user's privacy profile with mandatory consent."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}

    primary_email = payload.get("primary_email") or g.current_user.get("email")
    if not primary_email:
        return jsonify({
            "status": "error",
            "message": "Primary email is required for privacy profile.",
            "code": "MISSING_PRIMARY_EMAIL"
        }), 400

    consent_granted = bool(payload.get("consent_granted", True))

    try:
        profile = service.create_or_update_privacy_profile(
            user_id=user_id,
            primary_email=primary_email,
            full_name=payload.get("full_name"),
            secondary_emails=payload.get("secondary_emails", []),
            phone_numbers=payload.get("phone_numbers", []),
            public_usernames=payload.get("public_usernames", []),
            social_profiles=payload.get("social_profiles", []),
            website_urls=payload.get("website_urls", []),
            authorized_domains=payload.get("authorized_domains", []),
            known_exposure_notes=payload.get("known_exposure_notes"),
            consent_granted=consent_granted
        )
        return jsonify({
            "status": "success",
            "message": "Privacy profile updated successfully.",
            "data": profile
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "INVALID_PROFILE_DATA"
        }), 400
    except Exception as e:
        logger.error(f"Error saving privacy profile for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error saving privacy profile.",
            "code": "PROFILE_SAVE_FAILED"
        }), 500


@privacy_bp.route("/profile", methods=["DELETE"])
@login_required
@csrf_protect
def delete_privacy_profile():
    """Soft-deletes authenticated user's privacy profile."""
    user_id = g.current_user["id"]
    try:
        success = repo.delete_privacy_profile(user_id)
        if not success:
            return jsonify({
                "status": "error",
                "message": "Privacy profile not found or already deleted.",
                "code": "PROFILE_NOT_FOUND"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Privacy profile removed successfully.",
            "data": {"deleted": True}
        }), 200
    except Exception as e:
        logger.error(f"Error deleting privacy profile for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error deleting privacy profile.",
            "code": "PROFILE_DELETE_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 3. Data Brokers Catalogue
# ------------------------------------------------------------------------------

@privacy_bp.route("/brokers", methods=["GET"])
@login_required
def list_data_brokers():
    """Lists jurisdiction-aware data broker catalogue entries with query filters."""
    jurisdiction = request.args.get("jurisdiction")
    country = request.args.get("country")
    search = request.args.get("search")
    category = request.args.get("category")
    verification_status = request.args.get("verification_status")
    limit = int(request.args.get("limit", 100))

    try:
        brokers = repo.list_data_brokers(
            jurisdiction=jurisdiction,
            country_code=country,
            search_query=search,
            provider_category=category,
            verification_status=verification_status,
            limit=limit
        )
        return jsonify({
            "status": "success",
            "message": f"Retrieved {len(brokers)} data broker entries.",
            "data": brokers
        }), 200
    except Exception as e:
        logger.error(f"Error listing data brokers: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve data brokers.",
            "code": "BROKERS_FETCH_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 4. Privacy Exposure Assessment Engine
# ------------------------------------------------------------------------------

@privacy_bp.route("/assess", methods=["POST"])
@login_required
@csrf_protect
def run_privacy_assessment():
    """Triggers an on-demand, explainable multi-source privacy exposure assessment."""
    user_id = g.current_user["id"]
    try:
        result = service.perform_privacy_assessment(user_id)
        return jsonify({
            "status": "success",
            "message": "Privacy assessment completed successfully.",
            "data": result
        }), 201
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "PRECONDITION_FAILED"
        }), 400
    except Exception as e:
        logger.error(f"Error running privacy assessment for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error executing privacy assessment.",
            "code": "ASSESSMENT_EXECUTION_FAILED"
        }), 500


@privacy_bp.route("/assessments", methods=["GET"])
@login_required
def list_privacy_assessments():
    """Lists historical privacy assessment dossiers for the authenticated user."""
    user_id = g.current_user["id"]
    limit = int(request.args.get("limit", 10))
    try:
        assessments = repo.list_privacy_assessments(user_id, limit=limit)
        return jsonify({
            "status": "success",
            "message": f"Retrieved {len(assessments)} historical assessments.",
            "data": assessments
        }), 200
    except Exception as e:
        logger.error(f"Error listing assessments for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve assessments.",
            "code": "ASSESSMENTS_FETCH_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 5. Data Broker Removal Requests (Opt-Outs)
# ------------------------------------------------------------------------------

@privacy_bp.route("/removal-requests", methods=["GET"])
@login_required
def list_removal_requests():
    """Lists data broker removal requests with optional status filtering."""
    user_id = g.current_user["id"]
    status_filter = request.args.get("status")
    limit = int(request.args.get("limit", 50))
    try:
        requests_list = repo.list_removal_requests(user_id, status=status_filter, limit=limit)
        return jsonify({
            "status": "success",
            "message": f"Retrieved {len(requests_list)} removal requests.",
            "data": requests_list
        }), 200
    except Exception as e:
        logger.error(f"Error listing removal requests for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to list removal requests.",
            "code": "REMOVALS_FETCH_FAILED"
        }), 500


@privacy_bp.route("/removal-requests", methods=["POST"])
@login_required
@csrf_protect
def create_removal_request():
    """Generates a new data broker opt-out removal request tailored to broker jurisdiction."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}

    broker_id = payload.get("broker_id")
    if not broker_id:
        return jsonify({
            "status": "error",
            "message": "broker_id parameter is required.",
            "code": "MISSING_BROKER_ID"
        }), 400

    try:
        req_record = service.generate_removal_request(
            user_id=user_id,
            broker_id=int(broker_id),
            request_type=payload.get("request_type", "opt_out")
        )
        return jsonify({
            "status": "success",
            "message": "Removal request generated and awaiting explicit user approval.",
            "data": req_record
        }), 201
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "INVALID_REQUEST_PARAMETERS"
        }), 400
    except Exception as e:
        logger.error(f"Error creating removal request for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error generating removal request.",
            "code": "REMOVAL_CREATION_FAILED"
        }), 500


@privacy_bp.route("/removal-requests/<id_or_ref>", methods=["GET"])
@login_required
def get_removal_request(id_or_ref: str):
    """Retrieves full details of a single removal request."""
    user_id = g.current_user["id"]
    try:
        req_record = repo.get_removal_request(id_or_ref, user_id)
        if not req_record:
            return jsonify({
                "status": "error",
                "message": "Removal request not found.",
                "code": "NOT_FOUND"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Removal request retrieved successfully.",
            "data": req_record
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving removal request {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error retrieving request.",
            "code": "FETCH_FAILED"
        }), 500


@privacy_bp.route("/removal-requests/<id_or_ref>/approve", methods=["POST"])
@login_required
@csrf_protect
def approve_removal_request(id_or_ref: str):
    """Explicit user approval granting permission to dispatch the removal request."""
    user_id = g.current_user["id"]
    try:
        updated = service.approve_removal_request(id_or_ref, user_id)
        return jsonify({
            "status": "success",
            "message": "Removal request approved successfully and ready for submission.",
            "data": updated
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "APPROVAL_REJECTED"
        }), 400
    except Exception as e:
        logger.error(f"Error approving removal request {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error approving removal request.",
            "code": "APPROVAL_FAILED"
        }), 500


@privacy_bp.route("/removal-requests/<id_or_ref>/submit", methods=["POST"])
@login_required
@csrf_protect
def submit_removal_request(id_or_ref: str):
    """Submits an approved removal request via automated dispatch or provides manual instructions."""
    user_id = g.current_user["id"]
    try:
        submitted = service.submit_removal_request(id_or_ref, user_id)
        return jsonify({
            "status": "success",
            "message": "Removal request submitted. Tracking and follow-up reminders active.",
            "data": submitted
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "SUBMISSION_REJECTED"
        }), 400
    except Exception as e:
        logger.error(f"Error submitting removal request {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error submitting removal request.",
            "code": "SUBMISSION_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 6. Personal Data Rights Requests (DPDP / GDPR / CCPA)
# ------------------------------------------------------------------------------

@privacy_bp.route("/rights-requests", methods=["GET"])
@login_required
def list_rights_requests():
    """Lists statutory personal data rights requests."""
    user_id = g.current_user["id"]
    req_type = request.args.get("type")
    status = request.args.get("status")
    limit = int(request.args.get("limit", 50))
    try:
        requests_list = repo.list_rights_requests(user_id, request_type=req_type, status=status, limit=limit)
        return jsonify({
            "status": "success",
            "message": f"Retrieved {len(requests_list)} rights requests.",
            "data": requests_list
        }), 200
    except Exception as e:
        logger.error(f"Error listing rights requests: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to list rights requests.",
            "code": "RIGHTS_FETCH_FAILED"
        }), 500


@privacy_bp.route("/rights-requests", methods=["POST"])
@login_required
@csrf_protect
def create_rights_request():
    """Generates a statutory personal data rights request (DPDP Act, GDPR, CCPA)."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}

    request_type = payload.get("request_type")
    target_organisation = payload.get("target_organisation")
    target_jurisdiction = payload.get("target_jurisdiction", "IN_DPDP")
    justification = payload.get("justification")

    if not request_type or not target_organisation:
        return jsonify({
            "status": "error",
            "message": "request_type and target_organisation are required.",
            "code": "MISSING_REQUIRED_FIELDS"
        }), 400

    try:
        req_record = service.generate_statutory_rights_request(
            user_id=user_id,
            request_type=request_type,
            target_organisation=target_organisation,
            target_jurisdiction=target_jurisdiction,
            justification=justification
        )
        return jsonify({
            "status": "success",
            "message": f"Statutory {request_type.upper()} notice prepared under {target_jurisdiction}.",
            "data": req_record
        }), 201
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "INVALID_RIGHTS_REQUEST"
        }), 400
    except Exception as e:
        logger.error(f"Error creating rights request for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error generating statutory notice.",
            "code": "RIGHTS_CREATION_FAILED"
        }), 500


@privacy_bp.route("/rights-requests/<id_or_ref>", methods=["PATCH"])
@login_required
@csrf_protect
def update_rights_request(id_or_ref: str):
    """Updates status or response notes on an existing rights request."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}

    new_status = payload.get("status")
    if not new_status:
        return jsonify({
            "status": "error",
            "message": "status parameter is required.",
            "code": "MISSING_STATUS"
        }), 400

    try:
        updated = repo.update_rights_request(
            request_id_or_pk=id_or_ref,
            user_id=user_id,
            new_status=new_status,
            tracking_reference=payload.get("tracking_reference"),
            organisation_response=payload.get("organisation_response")
        )
        if not updated:
            return jsonify({
                "status": "error",
                "message": "Rights request not found or access denied.",
                "code": "NOT_FOUND"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Rights request updated successfully.",
            "data": updated
        }), 200
    except Exception as e:
        logger.error(f"Error updating rights request {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error updating rights request.",
            "code": "UPDATE_FAILED"
        }), 500


@privacy_bp.route("/rights-requests/<id_or_ref>/extend", methods=["POST"])
@login_required
@csrf_protect
def extend_rights_request(id_or_ref: str):
    """Applies a statutory extension under GDPR Article 12(3) or CCPA § 1798.130."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}
    reason = payload.get("extension_reason")
    if not reason:
        return jsonify({
            "status": "error",
            "message": "extension_reason parameter is required.",
            "code": "MISSING_EXTENSION_REASON"
        }), 400

    notif_date_str = payload.get("notification_date")
    notif_method = payload.get("notification_method", "manual_email")
    delivery_ref = payload.get("delivery_reference")
    requested_months = int(payload.get("requested_months", 2))

    try:
        from datetime import date
        parsed_notif_date = date.fromisoformat(notif_date_str) if notif_date_str else None
        updated = service.extend_statutory_rights_request(
            request_id_or_pk=id_or_ref,
            user_id=user_id,
            extension_reason=reason,
            notification_date=parsed_notif_date,
            notification_method=notif_method,
            delivery_reference=delivery_ref,
            requested_months=requested_months
        )
        msg = (
            "Manual user notification recorded and statutory extension registered."
            if notif_method == "manual_email"
            else "Statutory extension recorded with verified delivery reference."
        )
        return jsonify({
            "status": "success",
            "message": msg,
            "data": updated
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "EXTENSION_REJECTED"
        }), 400
    except Exception as e:
        logger.error(f"Error extending rights request {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error extending rights request.",
            "code": "EXTENSION_FAILED"
        }), 500


# ------------------------------------------------------------------------------
# 7. Consent Management Lifecycle
# ------------------------------------------------------------------------------

@privacy_bp.route("/consents", methods=["GET"])
@login_required
def list_consents():
    """Lists user-managed consent authorizations."""
    user_id = g.current_user["id"]
    status = request.args.get("status")
    limit = int(request.args.get("limit", 50))
    try:
        consents = repo.list_consent_records(user_id, status=status, limit=limit)
        return jsonify({
            "status": "success",
            "message": f"Retrieved {len(consents)} consent records.",
            "data": consents
        }), 200
    except Exception as e:
        logger.error(f"Error listing consents: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to list consent records.",
            "code": "CONSENTS_FETCH_FAILED"
        }), 500


@privacy_bp.route("/consents", methods=["POST"])
@login_required
@csrf_protect
def create_consent():
    """Records a new third-party permission / consent authorization."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}

    org_name = payload.get("organisation_name")
    perm_name = payload.get("permission_name")
    purpose = payload.get("purpose")

    if not org_name or not perm_name or not purpose:
        return jsonify({
            "status": "error",
            "message": "organisation_name, permission_name, and purpose are required.",
            "code": "MISSING_REQUIRED_FIELDS"
        }), 400

    try:
        record = service.record_new_consent(
            user_id=user_id,
            organisation_name=org_name,
            permission_name=perm_name,
            purpose=purpose,
            data_categories=payload.get("data_categories", ["Contact Details"]),
            withdrawal_process=payload.get("withdrawal_process", "Email notification or customer portal toggle"),
            withdrawal_method=payload.get("withdrawal_method", "email_notice"),
            reminder_cadence_days=int(payload.get("reminder_cadence_days", 180)),
            notes=payload.get("notes")
        )
        return jsonify({
            "status": "success",
            "message": "Consent permission recorded successfully.",
            "data": record
        }), 201
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "INVALID_CONSENT_DATA"
        }), 400
    except Exception as e:
        logger.error(f"Error creating consent for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error recording consent.",
            "code": "CONSENT_RECORD_FAILED"
        }), 500


@privacy_bp.route("/consents/<id_or_ref>/withdraw", methods=["POST"])
@login_required
@csrf_protect
def withdraw_consent(id_or_ref: str):
    """Stage 1: Records withdrawal intent within IDGuard (user-initiated, unverified, awaiting external notice dispatch)."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}
    notes = payload.get("notes")

    try:
        record = service.withdraw_user_consent(id_or_ref, user_id, notes=notes)
        return jsonify({
            "status": "success",
            "message": "Consent withdrawal intent recorded locally within IDGuard (unverified, awaiting notice transmission).",
            "data": record
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "WITHDRAWAL_FAILED"
        }), 404
    except Exception as e:
        logger.error(f"Error withdrawing consent {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error withdrawing consent.",
            "code": "WITHDRAWAL_ERROR"
        }), 500


@privacy_bp.route("/consents/<id_or_ref>/dispatch", methods=["POST"])
@login_required
@csrf_protect
def dispatch_consent(id_or_ref: str):
    """Stage 2: Records transmission of the withdrawal notice. Differentiates manual user entry from automated dispatch."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}
    dispatch_method = payload.get("dispatch_method", "email_notice")
    dispatch_reference = payload.get("dispatch_reference")
    notes = payload.get("notes")
    is_automated = bool(payload.get("is_automated", False))

    try:
        record = service.dispatch_user_consent(
            consent_id_or_pk=id_or_ref,
            user_id=user_id,
            dispatch_method=dispatch_method,
            dispatch_reference=dispatch_reference,
            notes=notes,
            is_automated=is_automated
        )
        msg = (
            "Automated provider dispatch completed successfully."
            if is_automated
            else "Manual notice dispatch reference recorded (user-reported reference; unverified transmission)."
        )
        return jsonify({
            "status": "success",
            "message": msg,
            "data": record
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "DISPATCH_FAILED"
        }), 400
    except Exception as e:
        logger.error(f"Error dispatching consent notice {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error dispatching consent notice.",
            "code": "DISPATCH_ERROR"
        }), 500


@privacy_bp.route("/consents/<id_or_ref>/confirm-external", methods=["POST"])
@login_required
@csrf_protect
def confirm_external_consent(id_or_ref: str):
    """Stage 3: Records external confirmation of revocation. Differentiates user-reported string from verified controller integration."""
    user_id = g.current_user["id"]
    payload = request.get_json(silent=True) or {}
    ack_ref = payload.get("acknowledgment_reference")
    notes = payload.get("notes")
    is_verified = bool(payload.get("is_verified", False))

    if not ack_ref or not str(ack_ref).strip():
        return jsonify({
            "status": "error",
            "message": "acknowledgment_reference parameter is required to substantiate external confirmation.",
            "code": "MISSING_ACKNOWLEDGMENT_REF"
        }), 400

    try:
        record = service.confirm_external_consent_revocation(
            consent_id_or_pk=id_or_ref,
            user_id=user_id,
            acknowledgment_reference=str(ack_ref).strip(),
            notes=notes,
            is_verified=is_verified
        )
        msg = (
            "External acknowledgment confirmed and verified through active controller integration."
            if is_verified
            else "External acknowledgment recorded (user-reported reference; unverified by controller integration)."
        )
        return jsonify({
            "status": "success",
            "message": msg,
            "data": record
        }), 200
    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "code": "CONFIRMATION_FAILED"
        }), 400
    except Exception as e:
        logger.error(f"Error confirming external consent {id_or_ref}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Internal error recording external confirmation.",
            "code": "CONFIRM_ERROR"
        }), 500


# ------------------------------------------------------------------------------
# 8. Export Dossier
# ------------------------------------------------------------------------------

@privacy_bp.route("/export", methods=["GET"])
@login_required
def export_privacy_dossier():
    """Generates and downloads a signed, formatted privacy audit dossier text file."""
    user_id = g.current_user["id"]
    try:
        report_text = service.generate_privacy_export_text(user_id)
        filename = f"IDGuard-Privacy-Audit-{user_id}.txt"
        return Response(
            report_text,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )
    except Exception as e:
        logger.error(f"Error exporting privacy dossier for user {user_id}: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to generate privacy audit export.",
            "code": "EXPORT_FAILED"
        }), 500
