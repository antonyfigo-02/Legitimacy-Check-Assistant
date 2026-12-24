import os
from flask import Flask, jsonify
from flask_cors import CORS
from .config import (
    config_by_name,
    DevelopmentConfig,
    ensure_storage_directories,
    INSECURE_SECRET_FALLBACKS
)
from .limiter import limiter


def create_app(config_name=None):
    """
    Application factory for IDGuard backend.
    
    :param config_name: 'development', 'testing', or 'production'
    :return: Configured Flask application instance
    """
    if config_name is None:
        config_name = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")).lower()

    app = Flask(__name__)
    
    # Load configuration
    config_class = config_by_name.get(config_name, DevelopmentConfig)
    
    # If production, validate strict security requirements
    if config_name == "production" or getattr(config_class, "ENV", "") == "production":
        secret = os.getenv("SECRET_KEY", "").strip()
        lower_secret = secret.lower()
        is_known_insecure = (
            secret in INSECURE_SECRET_FALLBACKS
            or "change-in-production" in lower_secret
            or "change-me" in lower_secret
            or "your-secret" in lower_secret
            or "dev-secret" in lower_secret
            or "insecure" in lower_secret
        )
        if not secret or is_known_insecure or len(secret) < 16:
            raise RuntimeError(
                "PRODUCTION CONFIGURATION ERROR: SECRET_KEY environment variable is missing, "
                "too short (<16 chars), or set to an insecure default. A secure random secret "
                "is mandatory in production."
            )

        rate_storage = os.getenv("RATELIMIT_STORAGE_URI", "").strip()
        if not rate_storage or rate_storage.lower() == "memory://" or rate_storage.lower().startswith("memory:"):
            raise RuntimeError(
                "PRODUCTION CONFIGURATION ERROR: RATELIMIT_STORAGE_URI is unset, empty, or set to 'memory://'. "
                "In-memory rate-limit storage is prohibited in production multi-worker environments. "
                "A shared storage backend URI (e.g. redis://[[username]:password@]host[:port][/database] "
                "or rediss:// for TLS) is mandatory via the RATELIMIT_STORAGE_URI environment variable."
            )
        valid_schemes = ("redis://", "rediss://", "memcached://")
        if not any(rate_storage.lower().startswith(s) for s in valid_schemes):
            raise RuntimeError(
                f"PRODUCTION CONFIGURATION ERROR: Unsupported RATELIMIT_STORAGE_URI scheme in '{rate_storage}'. "
                f"Supported schemes: {', '.join(valid_schemes)}."
            )

    import inspect
    if inspect.isclass(config_class):
        app.config.from_object(config_class())
    else:
        app.config.from_object(config_class)

    # Ensure storage directories exist and verify write access
    try:
        ensure_storage_directories(app.config.get("STORAGE_ROOT"))
    except Exception as e:
        app.logger.warning(f"Storage directory verification warning: {e}")

    # Reverse-proxy preparation: apply Werkzeug ProxyFix in production ONLY when explicitly enabled
    use_proxyfix = os.getenv("USE_PROXYFIX", str(app.config.get("USE_PROXYFIX", "false"))).lower() in ("true", "1", "yes")
    if (app.config.get("ENV") == "production" or config_name == "production") and use_proxyfix:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=int(app.config.get("PROXYFIX_X_FOR", 1)),
            x_proto=int(app.config.get("PROXYFIX_X_PROTO", 1)),
            x_host=int(app.config.get("PROXYFIX_X_HOST", 0)),
            x_port=int(app.config.get("PROXYFIX_X_PORT", 1)),
            x_prefix=int(app.config.get("PROXYFIX_X_PREFIX", 0)),
        )

    # Initialize rate limiter
    limiter.enabled = app.config.get("RATELIMIT_ENABLED", True)
    limiter.init_app(app)

    # Diagnostic model weights presence check
    try:
        from .services.face_service import check_face_model_status
        from .services.deepfake_service import check_deepfake_model_status
        face_stat = check_face_model_status()
        deepfake_stat = check_deepfake_model_status()
        app.config["AI_MODELS_READY"] = bool(face_stat.get("ready") and deepfake_stat.get("ready"))
        if not app.config["AI_MODELS_READY"]:
            app.logger.warning(
                "AI MODEL WEIGHTS MISSING OR UNVERIFIED: One or more ONNX models are absent. "
                "AI biometric and deepfake screening features will report unavailable. "
                "Run 'python backend/scripts/setup_models.py' to provision weights."
            )
    except Exception as e:
        app.config["AI_MODELS_READY"] = False
        app.logger.warning(f"Model status inspection warning: {e}")

    # Configure CORS for frontend communication
    CORS(
        app,
        resources={r"/api/*": {"origins": app.config.get("CORS_ORIGINS", "*")}},
        supports_credentials=True,
    )

    # Initialize Database Lifecycle Management
    from .db import init_app as init_db
    init_db(app)

    # Register API Blueprints
    from .api import api_bp
    app.register_blueprint(api_bp)

    # Global Error Handlers
    @app.errorhandler(404)
    def handle_not_found(e):
        return jsonify({
            "error": "Not Found",
            "message": "The requested resource was not found on the server.",
            "status_code": 404
        }), 404

    @app.errorhandler(429)
    def handle_rate_limit_exceeded(e):
        return jsonify({
            "error": "Too Many Requests",
            "message": "Rate limit exceeded. Please wait and retry later.",
            "status_code": 429
        }), 429

    @app.errorhandler(500)
    def handle_internal_error(e):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred while processing the request.",
            "status_code": 500
        }), 500

    return app
