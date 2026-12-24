"""
IDGuard Unified Explainable AI Risk Assessment REST API Blueprint (Module 09)
Provides authenticated REST endpoints for:
- Latest Unified Security Posture & Screening Score
- On-demand Re-assessment with CSRF Protection
- Chronological Assessment Snapshot History
- Detailed Ingested Signals and Cross-Module Evidence Chains
- Telemetry & Coverage Breakdown for all 8 Contributing Modules
- Active Risk Policy Version & Rule Specifications
"""
from flask import Blueprint, request, jsonify, g, current_app
from ..utils.security import login_required, csrf_protect
from ..services.unified_risk_service import UnifiedRiskService
from ..services import unified_risk_repository as risk_repo

risk_bp = Blueprint("risk", __name__, url_prefix="/v1/risk")
_risk_service = UnifiedRiskService()


@risk_bp.route("/overview", methods=["GET"])
@login_required
def get_risk_overview():
    """
    Returns latest unified security posture, score, key findings, and coverage.
    If no assessment exists yet, runs an initial baseline evaluation.
    """
    user_id = g.current_user["id"]
    try:
        latest = risk_repo.get_latest_risk_assessment(user_id)
        if not latest:
            latest = _risk_service.assess_user_risk(user_id, trigger_source="initial")
            latest = risk_repo.get_latest_risk_assessment(user_id) or latest

        coverage = _risk_service.get_module_coverage(user_id)

        return jsonify({
            "status": "success",
            "data": {
                "assessment": latest,
                "module_coverage": coverage
            }
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving unified risk overview: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve risk overview."}), 500


@risk_bp.route("/assess", methods=["POST"])
@login_required
@csrf_protect
def trigger_assessment():
    """
    Triggers an on-demand re-evaluation of user security posture across all 8 modules.
    Requires CSRF token.
    """
    user_id = g.current_user["id"]
    try:
        result = _risk_service.assess_user_risk(user_id, trigger_source="manual")
        return jsonify({
            "status": "success",
            "message": "Risk assessment completed successfully.",
            "data": result
        }), 200
    except Exception as e:
        current_app.logger.error("Error executing risk assessment: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to evaluate risk assessment."}), 500


@risk_bp.route("/history", methods=["GET"])
@login_required
def get_assessment_history():
    """
    Returns chronological timeline of historical assessments for score delta tracking.
    """
    user_id = g.current_user["id"]
    limit = request.args.get("limit", 20, type=int)
    try:
        history = risk_repo.list_user_risk_assessments(user_id, limit=limit)
        return jsonify({
            "status": "success",
            "count": len(history),
            "data": history
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving risk history: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve risk history."}), 500


@risk_bp.route("/assessments/<assessment_id>", methods=["GET"])
@login_required
def get_assessment_detail(assessment_id: str):
    """
    Retrieves full details of a specific assessment snapshot by ID ensuring user ownership.
    """
    user_id = g.current_user["id"]
    try:
        assessment = risk_repo.get_risk_assessment_by_id(user_id, assessment_id)
        if not assessment:
            return jsonify({"status": "error", "message": "Assessment not found or access denied."}), 404

        return jsonify({
            "status": "success",
            "data": assessment
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving assessment %s: %s", assessment_id, e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve assessment details."}), 500


@risk_bp.route("/assessments/<assessment_id>/signals", methods=["GET"])
@login_required
def get_assessment_signals(assessment_id: str):
    """
    Retrieves all normalized signals ingested during a specific assessment.
    """
    user_id = g.current_user["id"]
    try:
        # Verify user ownership of the parent assessment
        parent = risk_repo.get_risk_assessment_by_id(user_id, assessment_id)
        if not parent:
            return jsonify({"status": "error", "message": "Assessment not found or access denied."}), 404

        signals = risk_repo.get_assessment_signals(user_id, assessment_id)
        return jsonify({
            "status": "success",
            "assessment_id": assessment_id,
            "count": len(signals),
            "data": signals
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving signals for assessment %s: %s", assessment_id, e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve assessment signals."}), 500


@risk_bp.route("/assessments/<assessment_id>/correlations", methods=["GET"])
@login_required
def get_assessment_correlations(assessment_id: str):
    """
    Retrieves cross-module correlated evidence chains for a specific assessment.
    """
    user_id = g.current_user["id"]
    try:
        parent = risk_repo.get_risk_assessment_by_id(user_id, assessment_id)
        if not parent:
            return jsonify({"status": "error", "message": "Assessment not found or access denied."}), 404

        correlations = risk_repo.get_assessment_correlations(user_id, assessment_id)
        return jsonify({
            "status": "success",
            "assessment_id": assessment_id,
            "count": len(correlations),
            "data": correlations
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving correlations for assessment %s: %s", assessment_id, e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve correlations."}), 500


@risk_bp.route("/module-coverage", methods=["GET"])
@login_required
def get_module_coverage():
    """
    Returns real-time status, record counts, and last activity across all 8 modules.
    """
    user_id = g.current_user["id"]
    try:
        coverage = _risk_service.get_module_coverage(user_id)
        return jsonify({
            "status": "success",
            "data": coverage
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving module coverage: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve module coverage."}), 500


@risk_bp.route("/policy", methods=["GET"])
@login_required
def get_policy():
    """
    Returns active risk policy definition, domain weights, and correlation rules.
    """
    try:
        policy = risk_repo.get_active_risk_policy()
        return jsonify({
            "status": "success",
            "data": policy
        }), 200
    except Exception as e:
        current_app.logger.error("Error retrieving active policy: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to retrieve risk policy."}), 500

