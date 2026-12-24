"""
IDGuard Security Report Generation REST API Blueprint (Module 11 - Part B)
Provides authenticated endpoints for generating, listing, and downloading official security reports.
"""
from flask import Blueprint, request, jsonify, g, send_file, current_app
from ..utils.security import login_required, csrf_protect
from ..services.report_service import ReportService

reports_bp = Blueprint("reports", __name__, url_prefix="/v1/reports")
_report_service = ReportService()


@reports_bp.route("", methods=["GET"])
@reports_bp.route("/", methods=["GET"])
@login_required
def list_reports():
    """Lists generated reports for authenticated user."""
    user_id = g.current_user["id"]
    try:
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", 25))
        offset = max(0, (page - 1) * page_size)

        items, total = _report_service.list_reports(user_id=user_id, limit=page_size, offset=offset)
        return jsonify({
            "status": "success",
            "data": {
                "reports": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, (total + page_size - 1) // page_size)
            }
        }), 200
    except Exception as e:
        current_app.logger.error("Error listing reports: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to list reports."}), 500


@reports_bp.route("/generate", methods=["POST"])
@login_required
@csrf_protect
def generate_report():
    """
    Generates a security report for an alert, incident, assessment, or comprehensive account summary.
    Supported formats: 'pdf', 'json', 'csv'.
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    report_scope = (data.get("report_scope") or "comprehensive_summary").lower()
    target_id = data.get("target_reference_id") or data.get("target_id")
    report_format = (data.get("report_format") or "pdf").lower()

    if report_format not in ("pdf", "json", "csv"):
        return jsonify({"status": "error", "message": "Invalid report_format. Must be 'pdf', 'json', or 'csv'."}), 400

    try:
        if report_scope == "alert":
            if not target_id:
                return jsonify({"status": "error", "message": "target_reference_id (alert ID) is required for alert report."}), 400
            report = _report_service.generate_alert_report(user_id, target_id, report_format)

        elif report_scope == "incident":
            if not target_id:
                return jsonify({"status": "error", "message": "target_reference_id (incident ID or number) is required for incident report."}), 400
            report = _report_service.generate_incident_report(user_id, target_id, report_format)

        elif report_scope == "unified_assessment":
            if not target_id:
                return jsonify({"status": "error", "message": "target_reference_id (assessment ID) is required for assessment report."}), 400
            report = _report_service.generate_assessment_report(user_id, str(target_id), report_format)

        elif report_scope == "comprehensive_summary":
            report = _report_service.generate_summary_report(user_id, report_format)

        else:
            return jsonify({"status": "error", "message": f"Unsupported report_scope: {report_scope}"}), 400

        return jsonify({
            "status": "success",
            "data": report,
            "message": f"{report['title']} successfully generated."
        }), 201

    except ValueError as ve:
        return jsonify({"status": "error", "message": str(ve)}), 404
    except Exception as e:
        current_app.logger.error("Error generating report: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to generate report."}), 500


@reports_bp.route("/<report_id>/download", methods=["GET"])
@login_required
def download_report(report_id):
    """
    Downloads an authorized report file after verifying integrity hash.
    """
    user_id = g.current_user["id"]
    try:
        file_path, download_name, mime_type, err = _report_service.get_report_file_for_download(report_id, user_id)
        if err:
            return jsonify({"status": "error", "message": err}), 404

        return send_file(
            file_path,
            as_attachment=True,
            download_name=download_name,
            mimetype=mime_type
        )
    except Exception as e:
        current_app.logger.error("Error downloading report: %s", e, exc_info=True)
        return jsonify({"status": "error", "message": "Failed to download report."}), 500

