from datetime import datetime, timezone
from flask import Blueprint, jsonify, current_app
from ..db import test_db_connection

health_bp = Blueprint("health", __name__)


@health_bp.route("/health", methods=["GET"])
@health_bp.route("/v1/health", methods=["GET"])
def health_check():
    """
    Health check endpoint.
    Returns the current operational status of the IDGuard backend API and MySQL database.
    """
    db_status = test_db_connection(current_app.config)
    ai_models_ready = current_app.config.get("AI_MODELS_READY", True)
    
    overall_status = "healthy" if (db_status.get("connected") and ai_models_ready) else "degraded"
    
    return jsonify({
        "status": overall_status,
        "service": current_app.config.get("SERVICE_NAME", "idguard-api"),
        "version": current_app.config.get("VERSION", "1.0.0"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": current_app.config.get("ENV", "development"),
        "database": {
            "status": "operational" if db_status.get("connected") else "disconnected",
            "server_version": db_status.get("server_version", "unknown"),
            "tables_count": db_status.get("tables_count", 0)
        },
        "ai_models": {
            "status": "operational" if ai_models_ready else "degraded",
            "weights_present": ai_models_ready
        },
        "modules": {
            "prevent": "operational",
            "detect": "operational",
            "alert": "operational",
            "protect": "operational",
            "recover": "operational"
        }
    }), 200

