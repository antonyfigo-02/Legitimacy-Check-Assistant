from flask import Blueprint
from .health import health_bp
from .phishing import phishing_bp
from .auth import auth_bp
from .documents import documents_bp
from .face import face_bp
from .deepfake import deepfake_bp
from .identity import identity_bp
from .payments import payments_bp
from .privacy import privacy_bp
from .account_security import account_security_bp
from .risk import risk_bp
from .alerts import alerts_bp
from .incidents import incidents_bp
from .evidence import evidence_bp
from .reports import reports_bp
from .search import search_bp

api_bp = Blueprint("api", __name__, url_prefix="/api")
api_bp.register_blueprint(health_bp)
api_bp.register_blueprint(phishing_bp)
api_bp.register_blueprint(auth_bp)
api_bp.register_blueprint(documents_bp)
api_bp.register_blueprint(face_bp)
api_bp.register_blueprint(deepfake_bp)
api_bp.register_blueprint(identity_bp)
api_bp.register_blueprint(payments_bp)
api_bp.register_blueprint(privacy_bp)
api_bp.register_blueprint(account_security_bp)
api_bp.register_blueprint(risk_bp)
api_bp.register_blueprint(alerts_bp)
api_bp.register_blueprint(incidents_bp)
api_bp.register_blueprint(evidence_bp)
api_bp.register_blueprint(reports_bp)
api_bp.register_blueprint(search_bp)


