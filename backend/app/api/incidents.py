"""
IDGuard Incident Case Management REST API Blueprint (Module 11 - Part A)
Provides authenticated endpoints for incident case files, alert associations, notes, and timelines.
"""
from flask import Blueprint, request, jsonify, g, current_app
from ..utils.security import login_required, csrf_protect
from ..services.incident_service import IncidentService
from ..services.alert_service import AlertService

incidents_bp = Blueprint("incidents", __name__, url_prefix="/v1/incidents")
_incident_service = IncidentService()
_alert_service = AlertService()


# -----------------------------------------------------------------------------
# Incidents Endpoints
# -----------------------------------------------------------------------------

@incidents_bp.route("", methods=["GET"])
@incidents_bp.route("/", methods=["GET"])
@login_required
def list_incidents():
    """Lists incidents for authenticated user."""
    user_id = g.current_user["id"]
    try:
        status = request.args.get("status")
        severity = request.args.get("severity")
        category = request.args.get("category")
        search = request.args.get("search")
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", 25))

        res = _incident_service.list_incidents(
            user_id=user_id,
            status=status,
            severity=severity,
            category=category,
            search=search,
            page=page,
            page_size=page_size
        )
        return jsonify({"status": "success", "data": res}), 200
    except Exception as e:
        current_app.logger.error("Error listing incidents: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to list incidents."}), 500


@incidents_bp.route("", methods=["POST"])
@incidents_bp.route("/", methods=["POST"])
@login_required
@csrf_protect
def create_incident_endpoint():
    """Creates a new incident case file."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    title = data.get("title")
    category = data.get("category", "multiple_related_security_events")
    severity = data.get("severity", "warning")
    description = data.get("description")
    alert_ids = data.get("alert_ids")

    if not title:
        return jsonify({"status": "error", "message": "Incident title is required."}), 400

    try:
        inc = _incident_service.create_incident(
            user_id=user_id,
            title=title,
            category=category,
            severity=severity,
            description=description,
            alert_ids=alert_ids
        )
        return jsonify({"status": "success", "data": inc, "message": "Incident case created."}), 201
    except Exception as e:
        current_app.logger.error("Error creating incident: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to create incident."}), 500


@incidents_bp.route("/from-alert", methods=["POST"])
@login_required
@csrf_protect
def open_incident_from_alert():
    """Promotes an existing threat alert to an incident case."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    alert_id = data.get("alert_id")
    title = data.get("title")
    category = data.get("category")

    if not alert_id:
        return jsonify({"status": "error", "message": "alert_id is required."}), 400

    try:
        inc = _incident_service.open_incident_from_alert(
            alert_id_or_pk=alert_id,
            user_id=user_id,
            title=title,
            category=category
        )
        if not inc:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": inc, "message": "Incident opened from alert."}), 201
    except Exception as e:
        current_app.logger.error("Error opening incident from alert: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to open incident."}), 500


@incidents_bp.route("/<incident_id>", methods=["GET"])
@login_required
def get_incident_detail(incident_id):
    """Retrieves full incident case file with linked alerts and timeline."""
    user_id = g.current_user["id"]
    try:
        inc = _incident_service.get_incident(incident_id, user_id)
        if not inc:
            return jsonify({"status": "error", "message": "Incident not found."}), 404
        return jsonify({"status": "success", "data": inc}), 200
    except Exception as e:
        current_app.logger.error("Error getting incident: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve incident."}), 500


@incidents_bp.route("/<incident_id>", methods=["PATCH"])
@login_required
@csrf_protect
def update_incident_endpoint(incident_id):
    """Updates status or notes for an incident."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    notes = data.get("notes")

    if not new_status:
        return jsonify({"status": "error", "message": "status is required."}), 400

    try:
        updated = _incident_service.update_status(
            incident_id_or_pk=incident_id,
            user_id=user_id,
            new_status=new_status,
            notes=notes
        )
        if not updated:
            return jsonify({"status": "error", "message": "Incident not found or invalid status transition."}), 400
        return jsonify({"status": "success", "data": updated, "message": "Incident updated."}), 200
    except Exception as e:
        current_app.logger.error("Error updating incident: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to update incident."}), 500


@incidents_bp.route("/<incident_id>/alerts", methods=["POST"])
@login_required
@csrf_protect
def link_alert_endpoint(incident_id):
    """Associates an alert with the incident."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    alert_id = data.get("alert_id")
    relationship_type = data.get("relationship_type", "directly_linked_association")
    notes = data.get("notes")

    if not alert_id:
        return jsonify({"status": "error", "message": "alert_id is required."}), 400

    try:
        updated = _incident_service.add_alert_to_incident(
            incident_id_or_pk=incident_id,
            alert_id_or_pk=alert_id,
            user_id=user_id,
            relationship_type=relationship_type,
            notes=notes
        )
        if not updated:
            return jsonify({"status": "error", "message": "Incident or alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert associated with incident."}), 200
    except Exception as e:
        current_app.logger.error("Error associating alert with incident: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to associate alert."}), 500


@incidents_bp.route("/<incident_id>/alerts/<alert_id>", methods=["DELETE"])
@login_required
@csrf_protect
def remove_alert_endpoint(incident_id, alert_id):
    """Dissociates an alert from the incident."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    reason = data.get("reason", "Dissociated by user.")
    try:
        updated = _incident_service.remove_alert_from_incident(
            incident_id_or_pk=incident_id,
            alert_id_or_pk=alert_id,
            user_id=user_id,
            reason=reason
        )
        if not updated:
            return jsonify({"status": "error", "message": "Incident or alert link not found."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert dissociated from incident."}), 200
    except Exception as e:
        current_app.logger.error("Error removing alert link: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to remove alert link."}), 500


@incidents_bp.route("/<incident_id>/timeline", methods=["GET"])
@login_required
def get_incident_timeline(incident_id):
    """Retrieves chronological timeline for an incident."""
    user_id = g.current_user["id"]
    try:
        inc = _incident_service.get_incident(incident_id, user_id)
        if not inc:
            return jsonify({"status": "error", "message": "Incident not found."}), 404
        return jsonify({"status": "success", "data": {"incident_number": inc["incident_number"], "timeline": inc.get("timeline", [])}}), 200
    except Exception as e:
        current_app.logger.error("Error retrieving timeline: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve timeline."}), 500


@incidents_bp.route("/<incident_id>/notes", methods=["POST"])
@login_required
@csrf_protect
def add_incident_note_endpoint(incident_id):
    """Appends an investigative note to the incident timeline."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    title = data.get("title", "Investigation Note")
    note = data.get("note")

    if not note:
        return jsonify({"status": "error", "message": "note content is required."}), 400

    try:
        updated = _incident_service.add_investigation_note(
            incident_id_or_pk=incident_id,
            user_id=user_id,
            title=title,
            note=note
        )
        if not updated:
            return jsonify({"status": "error", "message": "Incident not found."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Investigation note added."}), 200
    except Exception as e:
        current_app.logger.error("Error adding incident note: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to add note."}), 500


# -----------------------------------------------------------------------------
# Suggested API Aliases: /api/v1/incidents/alerts*
# -----------------------------------------------------------------------------

@incidents_bp.route("/alerts", methods=["GET"])
@login_required
def proxy_list_alerts():
    """Proxy route to list alerts under /v1/incidents/alerts."""
    user_id = g.current_user["id"]
    res = _alert_service.list_alerts(
        user_id=user_id,
        severity=request.args.get("severity"),
        module_source=request.args.get("module"),
        status=request.args.get("status"),
        search=request.args.get("search"),
        page=int(request.args.get("page", 1)),
        page_size=int(request.args.get("page_size", 25))
    )
    return jsonify({"status": "success", "data": res}), 200


@incidents_bp.route("/alerts/<alert_id>", methods=["GET"])
@login_required
def proxy_get_alert(alert_id):
    """Proxy route to get alert under /v1/incidents/alerts/<alert_id>."""
    user_id = g.current_user["id"]
    alert = _alert_service.get_alert(alert_id, user_id)
    if not alert:
        return jsonify({"status": "error", "message": "Alert not found."}), 404
    return jsonify({"status": "success", "data": alert}), 200


@incidents_bp.route("/alerts/<alert_id>/acknowledge", methods=["POST"])
@login_required
@csrf_protect
def proxy_ack_alert(alert_id):
    """Proxy route to acknowledge alert under /v1/incidents/alerts/<alert_id>/acknowledge."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    updated = _alert_service.acknowledge_alert(alert_id, user_id, data.get("explanation"))
    if not updated:
        return jsonify({"status": "error", "message": "Alert not found."}), 404
    return jsonify({"status": "success", "data": updated, "message": "Alert acknowledged."}), 200


@incidents_bp.route("/alerts/<alert_id>/resolve", methods=["POST"])
@login_required
@csrf_protect
def proxy_resolve_alert(alert_id):
    """Proxy route to resolve alert under /v1/incidents/alerts/<alert_id>/resolve."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    updated = _alert_service.resolve_alert(alert_id, user_id, data.get("explanation"))
    if not updated:
        return jsonify({"status": "error", "message": "Alert not found."}), 404
    return jsonify({"status": "success", "data": updated, "message": "Alert resolved."}), 200


@incidents_bp.route("/alerts/<alert_id>/false-positive", methods=["POST"])
@login_required
@csrf_protect
def proxy_fp_alert(alert_id):
    """Proxy route to mark alert false positive under /v1/incidents/alerts/<alert_id>/false-positive."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    updated = _alert_service.mark_false_positive(alert_id, user_id, data.get("explanation"))
    if not updated:
        return jsonify({"status": "error", "message": "Alert not found."}), 404
    return jsonify({"status": "success", "data": updated, "message": "Alert marked false positive."}), 200

