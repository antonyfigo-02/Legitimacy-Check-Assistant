"""
IDGuard Unified Threat Alerts REST API Blueprint (Module 10)
Provides authenticated endpoints for alert triage, aggregation, status transitions, and metrics.
"""
from flask import Blueprint, request, jsonify, g, current_app
from ..utils.security import login_required, csrf_protect
from ..services.alert_service import AlertService

alerts_bp = Blueprint("alerts", __name__, url_prefix="/v1/alerts")
_alert_service = AlertService()


@alerts_bp.route("", methods=["GET"])
@alerts_bp.route("/", methods=["GET"])
@login_required
def list_alerts():
    """Lists alerts with filtering and pagination."""
    user_id = g.current_user["id"]
    try:
        severity = request.args.get("severity")
        module_source = request.args.get("module")
        status = request.args.get("status")
        is_read_str = request.args.get("is_read")
        search = request.args.get("search")
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", 25))

        is_read = None
        if is_read_str is not None:
            is_read = is_read_str.lower() in ("true", "1")

        result = _alert_service.list_alerts(
            user_id=user_id,
            severity=severity,
            module_source=module_source,
            status=status,
            is_read=is_read,
            search=search,
            page=page,
            page_size=page_size
        )
        return jsonify({"status": "success", "data": result}), 200
    except Exception as e:
        current_app.logger.error("Error listing alerts: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to list alerts."}), 500


@alerts_bp.route("/<alert_id>", methods=["GET"])
@login_required
def get_alert_detail(alert_id):
    """Retrieves single alert and full status transition history."""
    user_id = g.current_user["id"]
    try:
        alert = _alert_service.get_alert(alert_id, user_id)
        if not alert:
            return jsonify({"status": "error", "message": "Alert not found."}), 404
        return jsonify({"status": "success", "data": alert}), 200
    except Exception as e:
        current_app.logger.error("Error getting alert: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve alert."}), 500


@alerts_bp.route("/<alert_id>/acknowledge", methods=["POST"])
@login_required
@csrf_protect
def acknowledge_alert_endpoint(alert_id):
    """Acknowledges an alert."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    explanation = data.get("explanation")
    try:
        updated = _alert_service.acknowledge_alert(alert_id, user_id, explanation)
        if not updated:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert acknowledged."}), 200
    except Exception as e:
        current_app.logger.error("Error acknowledging alert: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to acknowledge alert."}), 500


@alerts_bp.route("/<alert_id>/investigate", methods=["POST"])
@login_required
@csrf_protect
def investigate_alert_endpoint(alert_id):
    """Sets alert status to investigating."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    explanation = data.get("explanation")
    try:
        updated = _alert_service.investigate_alert(alert_id, user_id, explanation)
        if not updated:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert moved to investigation."}), 200
    except Exception as e:
        current_app.logger.error("Error moving alert to investigation: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to update alert."}), 500


@alerts_bp.route("/<alert_id>/resolve", methods=["POST"])
@login_required
@csrf_protect
def resolve_alert_endpoint(alert_id):
    """Resolves an alert."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    explanation = data.get("explanation")
    try:
        updated = _alert_service.resolve_alert(alert_id, user_id, explanation)
        if not updated:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert resolved."}), 200
    except Exception as e:
        current_app.logger.error("Error resolving alert: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to resolve alert."}), 500


@alerts_bp.route("/<alert_id>/false-positive", methods=["POST"])
@login_required
@csrf_protect
def false_positive_alert_endpoint(alert_id):
    """Marks an alert as false positive."""
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    explanation = data.get("explanation")
    try:
        updated = _alert_service.mark_false_positive(alert_id, user_id, explanation)
        if not updated:
            return jsonify({"status": "error", "message": "Alert not found or access denied."}), 404
        return jsonify({"status": "success", "data": updated, "message": "Alert marked as false positive."}), 200
    except Exception as e:
        current_app.logger.error("Error marking false positive: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to update alert."}), 500


@alerts_bp.route("/sync", methods=["POST"])
@login_required
@csrf_protect
def sync_module_alerts():
    """Triggers on-demand synchronization of active threats from all 8 modules."""
    user_id = g.current_user["id"]
    try:
        synced = _alert_service.synchronize_module_alerts(user_id)
        return jsonify({"status": "success", "data": {"newly_synced_count": len(synced), "alerts": synced}}), 200
    except Exception as e:
        current_app.logger.error("Error syncing alerts: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to synchronize alerts."}), 500


@alerts_bp.route("/metrics", methods=["GET"])
@login_required
def get_metrics():
    """Returns alert statistics."""
    user_id = g.current_user["id"]
    try:
        metrics = _alert_service.get_alert_metrics(user_id)
        return jsonify({"status": "success", "data": metrics}), 200
    except Exception as e:
        current_app.logger.error("Error getting alert metrics: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve alert metrics."}), 500

